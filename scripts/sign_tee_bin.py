#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026, SpacemiT
#
# Pack tee.bin into a FIT image -- the counterpart of opensbi's itb rule
# (Makefile: $(platform_build_itb_dir)/%.itb: $(platform_src_its_dir)/%.its),
# where the ITS basename picks the output name and the signed variant is
# selected by a key directory plus mkimage's -k <key dir>:
#
#   optee.its      + no key dir  -> optee.itb       (unsigned)
#   optee_sign.its + key dir     -> optee_sign.itb  (sha256 + RSA signature)
#
# Nothing is platform specific here: the architecture and platform come from
# the conf.mk that the build already generated (<O>/conf.mk), which is where
# the platform ITS files live too:
#
#   <O>/conf.mk                -> ARCH=..., PLATFORM=...
#   core/arch/$(ARCH)/plat-$(PLATFORM)/optee[_sign].its
#
# Examples:
#   scripts/sign_tee_bin.py                        # unsigned, O= picked
#   O=out/riscv scripts/sign_tee_bin.py            # explicit build dir
#   KEY_DIR=/path/to/keys scripts/sign_tee_bin.py  # signed, KEY_DIR env
#   make KEY_DIR=/path/to/keys                     # via the platform link.mk
#
# A signed image is written next to tee.bin, followed by the mkimage listing,
# a hash cross-check and a fit_check_sign verification when a key is in play.

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EMPTY_DTS = "/dts-v1/;\n\n/ {\n};\n"
ITS_SIGN_SUFFIX = '_sign'


def die(msg):
    print("ERROR: %s" % msg, file=sys.stderr)
    return 1


def find_tool(explicit, env_var, name):
    for cand in (explicit, os.environ.get(env_var), name):
        if not cand:
            continue
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        found = shutil.which(cand)
        if found:
            return found
    return None


def conf_value(conf_mk, var):
    with open(conf_mk, 'r') as f:
        m = re.search(r'^%s=(.*)$' % re.escape(var), f.read(), re.M)
    return m.group(1).strip() if m else None


def find_build_dir(explicit):
    """Return the OP-TEE build dir: --o/$O, else the newest out/*/core/tee.bin."""
    for cand in (explicit, os.environ.get('O')):
        if cand:
            d = os.path.abspath(cand)
            if not os.path.isfile(os.path.join(d, 'conf.mk')):
                return None, ('no conf.mk in build dir %s: pass --o pointing at '
                              'an existing O= output' % d)
            return d, None
    out = os.path.join(ROOT, 'out')
    candidates = []
    if os.path.isdir(out):
        for name in sorted(os.listdir(out)):
            d = os.path.join(out, name)
            tee = os.path.join(d, 'core', 'tee.bin')
            if os.path.isfile(os.path.join(d, 'conf.mk')) and os.path.isfile(tee):
                candidates.append((os.path.getmtime(tee), d))
    if not candidates:
        return None, ('no build dir found: build OP-TEE first or pass --o '
                      '(no out/*/core/tee.bin)')
    candidates.sort()
    chosen = candidates[-1][1]
    print('Build dir    : %s (--o to select another)' % chosen)
    return chosen, None


def key_name_hint(its_path):
    with open(its_path, 'r') as f:
        m = re.search(r'key-name-hint\s*=\s*"([^"]+)"', f.read())
    return m.group(1) if m else None


def resolve_keys(its, key_dir, key_name):
    """Return (key_name, error_message) for a signing key directory."""
    if not os.path.isdir(key_dir):
        return None, 'key dir not found: %s' % key_dir
    hint = key_name or key_name_hint(its)
    if not hint:
        return None, ('no key name: pass --key-name or set key-name-hint in %s'
                      % its)
    for ext in ('.key', '.crt'):
        path = os.path.join(key_dir, hint + ext)
        if not os.path.isfile(path):
            return None, ('missing signing key %s (key-name-hint "%s"; use '
                          '--key-name for another key)' % (path, hint))
    return hint, None


def get_args():
    parser = argparse.ArgumentParser(
        description='Pack tee.bin into a FIT image (optee.itb / '
                    'optee_sign.itb)')
    parser.add_argument('--o', dest='build_dir',
                        default=os.environ.get('O'),
                        help='OP-TEE build dir (O=), holding conf.mk and '
                             'core/tee.bin. Default: $O, else the most '
                             'recently built out/*/core/tee.bin')
    parser.add_argument('--tee-bin', default=None,
                        help='tee.bin payload (default: <build dir>/'
                             'core/tee.bin)')
    parser.add_argument('--its', default=None,
                        help='ITS to pack (default: the platform ITS matching '
                             'the key dir: optee_sign.its when signed, else '
                             'optee.its)')
    parser.add_argument('--key-dir', default=os.environ.get('KEY_DIR'),
                        help='Directory with <key-name>.key and <key-name>.crt'
                             '. Default: $KEY_DIR. Absent packs unsigned.')
    parser.add_argument('--key-name', default=None,
                        help='Signing key name, overriding the ITS '
                             'key-name-hint (default: hint from the ITS)')
    parser.add_argument('--pubkey-dtb', default=None,
                        help='Also write the public key into this DTB '
                             '(mkimage -K), e.g. the SPL DTB so that it can '
                             'verify. Default: a scratch DTB used for the '
                             'verification step only')
    parser.add_argument('--out', default=None,
                        help='Output FIT image (default: <build dir>/core/'
                             '<ITS basename>.itb)')
    parser.add_argument('--mkimage', default=None,
                        help='mkimage to use (default: $MKIMAGE, else $PATH)')
    parser.add_argument('--fit-check-sign', default=None,
                        help='fit_check_sign for signature verification '
                             '(default: $FIT_CHECK_SIGN, else $PATH)')
    parser.add_argument('--dtc', default=None,
                        help='dtc used to create the scratch key DTB '
                             '(default: $DTC, else $PATH)')
    return parser.parse_args()


def main():
    args = get_args()

    build_dir, err = find_build_dir(args.build_dir)
    if err:
        return die(err)
    conf = os.path.join(build_dir, 'conf.mk')
    arch = conf_value(conf, 'ARCH')
    platform = conf_value(conf, 'PLATFORM')
    if not arch or not platform:
        return die('%s has no ARCH/PLATFORM: build OP-TEE first' % conf)
    assert arch is not None and platform is not None
    plat_dir = os.path.join(ROOT, 'core', 'arch', arch, 'plat-%s' % platform)

    signed = bool(args.key_dir)
    tee = os.path.abspath(args.tee_bin) if args.tee_bin else \
        os.path.join(build_dir, 'core', 'tee.bin')
    its = os.path.abspath(args.its) if args.its else \
        os.path.join(plat_dir, 'optee%s.its'
                     % (ITS_SIGN_SUFFIX if signed else ''))
    out = os.path.abspath(args.out) if args.out else \
        os.path.join(build_dir, 'core',
                     os.path.splitext(os.path.basename(its))[0] + '.itb')

    for path, what in ((tee, 'tee.bin payload'), (its, 'ITS')):
        if not os.path.isfile(path):
            return die('%s not found: %s' % (what, path))

    hint = None
    key_dir = None
    if args.key_dir:
        key_dir = os.path.abspath(args.key_dir)
        hint, err = resolve_keys(its, key_dir, args.key_name)
        if err:
            return die(err)

    mkimage = find_tool(args.mkimage, 'MKIMAGE', 'mkimage')
    if not mkimage:
        return die('mkimage not found: pass --mkimage, set $MKIMAGE or put '
                   'U-Boot tools on $PATH')

    os.makedirs(os.path.dirname(out), exist_ok=True)
    # /incbin/("./tee.bin") resolves against the ITS directory, so stage ITS
    # and payload together and keep only the finished .itb.
    stage = tempfile.mkdtemp(prefix='.sign-tee-', dir=os.path.dirname(out))
    pubkey_dtb = os.path.abspath(args.pubkey_dtb) if args.pubkey_dtb else None
    try:
        shutil.copyfile(tee, os.path.join(stage, 'tee.bin'))
        staged_its = os.path.join(stage, os.path.basename(its))
        with open(its, 'r') as f:
            text = f.read()
        if signed and hint != key_name_hint(its):
            text = re.sub(r'(key-name-hint\s*=\s*)"[^"]+"',
                          r'\1"%s"' % hint, text, count=1)
        with open(staged_its, 'w') as f:
            f.write(text)

        if signed and pubkey_dtb and not os.path.isfile(pubkey_dtb):
            # mkimage -K injects into an existing FDT, it cannot start one.
            print('Public key DTB %s does not exist, creating an empty one'
                  % pubkey_dtb)
        if signed and (not pubkey_dtb or not os.path.isfile(pubkey_dtb)):
            dtc = find_tool(args.dtc, 'DTC', 'dtc')
            if dtc:
                if not pubkey_dtb:
                    pubkey_dtb = os.path.join(stage, 'pubkey.dtb')
                else:
                    os.makedirs(os.path.dirname(pubkey_dtb), exist_ok=True)
                ret = subprocess.run([dtc, '-I', 'dts', '-O', 'dtb', '-o',
                                      pubkey_dtb, '-'],
                                     input=EMPTY_DTS, text=True,
                                     capture_output=True)
                if ret.returncode:
                    print('WARNING: dtc failed, skipping key DTB',
                          file=sys.stderr)
                    pubkey_dtb = None
            elif not pubkey_dtb:
                print('WARNING: dtc not found, skipping key DTB',
                      file=sys.stderr)
            else:
                return die('--pubkey-dtb %s does not exist and dtc is not '
                           'available to create it' % pubkey_dtb)
        elif not signed:
            pubkey_dtb = None

        cmd = [mkimage, '-f', os.path.basename(staged_its)]
        if signed:
            cmd += ['-k', key_dir]
        if pubkey_dtb:
            cmd += ['-K', pubkey_dtb]
        cmd += ['-r', out]
        if signed:
            print('Signing key  : %s/%s' % (key_dir, hint))
        print('+ ' + ' '.join(cmd))
        ret = subprocess.run(cmd, cwd=stage, capture_output=True, text=True)
        if ret.returncode:
            print(ret.stdout + ret.stderr, file=sys.stderr)
            return die('mkimage failed with %d' % ret.returncode)

        # Verify while the scratch key DTB still exists.
        verify = None
        if pubkey_dtb:
            fit_check = find_tool(args.fit_check_sign, 'FIT_CHECK_SIGN',
                                  'fit_check_sign')
            if fit_check:
                ver = subprocess.run([fit_check, '-f', out, '-k', pubkey_dtb],
                                     capture_output=True, text=True)
                # fit_check_sign reports the verdict on stderr
                combined = ver.stdout + ver.stderr
                verify = (fit_check, combined, 'Signature check OK' in combined)
                if not verify[2]:
                    print(combined, file=sys.stderr)
                    return die('signature verification failed for %s' % out)
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    res = subprocess.run([mkimage, '-l', out], capture_output=True, text=True)
    if res.returncode:
        return die('mkimage -l %s failed: %s' % (out, res.stderr.strip()))
    print(res.stdout, end='')

    # Cross-check the payload hash the FIT records against the payload itself.
    m = re.search(r'Hash algo:\s+(\S+)', res.stdout)
    algo = m.group(1) if m else None
    sha = hashlib.sha256(open(tee, 'rb').read()).hexdigest()
    if algo == 'sha256':
        m = re.search(r'Hash value:\s+([0-9a-fA-F]+)', res.stdout)
        if not m:
            return die('%s records no image hash' % out)
        if m.group(1).lower() != sha:
            return die('FIT hash %s != sha256(%s) %s'
                       % (m.group(1), os.path.basename(tee), sha))

    if verify:
        print('\n%s: Signature check OK (%s)'
              % (os.path.basename(verify[0]), pubkey_dtb))
    elif signed:
        print('\nWARNING: signature not verified (fit_check_sign or dtc '
              'unavailable)', file=sys.stderr)

    print('\nWrote %s' % out)
    print('Platform      : %s/%s (from %s)' % (arch, platform, conf))
    print('Payload hash  : %s' % algo)
    if algo == 'sha256':
        print('Payload sha256: %s (matches the hash inside the FIT)' % sha)
    print('Signature     : %s' % ('sha256,rsa2048:%s' % hint if signed
                                  else 'none (unsigned)'))
    return 0


if __name__ == "__main__":
    sys.exit(main())
