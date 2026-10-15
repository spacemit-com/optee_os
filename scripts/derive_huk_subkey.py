#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 SpacemiT Tech. Co., Ltd.
#
# Derive an OP-TEE HUK subkey (SSK, RPMB, DIE_ID, TA_ENC, UNIQUE_TA) the way
# the K3 TE200 platform does, given the ladder root and the wrapped-key
# material. The KDF layout mirrors core/drivers/crypto/te200/te200_huk.c
# (SP 800-38B CMAC as the SP 800-108 counter-mode PRF), so the output matches
# what this platform's huk_subkey_derive() returns.

import sys

USAGES = {'RPMB': 0, 'SSK': 1, 'DIE_ID': 2, 'UNIQUE_TA': 3, 'TA_ENC': 4}

# Wrapped-key material of the K3 in-tree ladder root (te200_ladder_root.eks),
# ek3 || ek2 || ek1, unwrapped in that order. Public and not device-specific:
# it is only meaningful against the root secret that matches it.
K3_EKS = bytes((
    0x50, 0xcf, 0x0f, 0x29, 0xd1, 0xcf, 0x64, 0x41,
    0xc5, 0xea, 0xac, 0xdb, 0xdd, 0x9a, 0xfc, 0xf4,   # ek3
    0x9c, 0x82, 0x04, 0x57, 0xb7, 0x17, 0xd9, 0x4a,
    0x55, 0x74, 0x2f, 0x30, 0x34, 0x16, 0x3b, 0x52,   # ek2
    0xf5, 0xa0, 0x33, 0x7b, 0x4b, 0xe8, 0x41, 0x84,
    0x51, 0x4e, 0x08, 0x86, 0x5d, 0x08, 0xbb, 0x6e,   # ek1
))


def hex_parse(s):
    try:
        return bytes.fromhex(s)
    except ValueError:
        try:
            # Try to pad with a '0' nibble in front
            print('Odd number of nibbles in hexadecimal string', file=sys.stderr)
            return bytes.fromhex('0' + s)
        except ValueError:
            raise


def uuid_bytes(ref):
    s = ref.replace('-', '')
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        raw = b''
    if len(raw) != 16:
        print(f'Invalid UUID {ref}: expected 32 hex digits', file=sys.stderr)
        sys.exit(1)
    # TEE_UUID in memory: time_low/time_mid/time_hi are little-endian, the
    # clock_seq and node fields keep byte order. pta/system.c hashes this
    # layout, not the canonical string.
    return raw[0:4][::-1] + raw[4:6][::-1] + raw[6:8][::-1] + raw[8:16]


def aes_ecb(key, data, decrypt=False):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, \
        modes

    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data)


def pem_to_modulus(path):
    import subprocess

    try:
        out = subprocess.check_output(
            ['openssl', 'rsa', '-in', path, '-noout', '-modulus'],
            stderr=subprocess.DEVNULL).decode().strip()
    except (OSError, subprocess.CalledProcessError):
        print(f'Cannot read RSA key {path}', file=sys.stderr)
        sys.exit(1)
    return bytes.fromhex(out.split('=', 1)[1])


def get_args():
    import argparse

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description='''Derive an OP-TEE HUK subkey as the K3 TE200 platform
                       does: run the SCA key ladder over the wrapped-key
                       material (eks), then SP 800-38B CMAC / SP 800-108
                       counter mode under the resulting working key.

                       The ladder in the description is emulated in
                       software. The real ladder never leaves the engine
                       and its root is per-die fuse material, so the only
                       root this script can be fed is one already read out
                       by other means (or a software test key). By using it
                       the root secret exists in host memory.''',
        epilog='''With --huk (bytes the engine kept as the root), L0 is emulated
                  as WK = AES-Decrypt(AES-Decrypt(AES-Decrypt(huk, ek3), ek2),
                  ek1), matching an SCA_ROOT_KEY ladder whose root secret is
                  those bytes. With --root-key the ladder is skipped and WK is
                  that key directly.

                  Each usage takes its own const_data from a named option:
                  UNIQUE_TA needs --uuid (the calling TA's UUID), RPMB needs
                  --cid (the card ID), TA_ENC needs --ta-sign-key (defaults to
                  keys/default_ta.pem, its RSA modulus is the const_data per
                  otp_stubs.c:49); SSK and DIE_ID pass none. The derived subkey
                  matches te200_huk.c only while the frozen KDF layout in that
                  file is unchanged: please don't use this script if it has
                  been.''')

    parser.add_argument('--usage', choices=list(USAGES),
                        help='Subkey usage (huk_subkey_usage)')
    parser.add_argument('--eks', type=hex_parse, default=K3_EKS,
                        help='''Wrapped-key material, 48 bytes ek3||ek2||ek1
                                (default: the K3 in-tree te200_ladder_root
                                material)''')
    src = parser.add_mutually_exclusive_group()
    src.add_argument('--huk', type=hex_parse,
                     help='''Hardware Unique Key (16 bytes) the engine kept
                             as the ladder root''')
    src.add_argument('--root-key', type=hex_parse,
                     help='''Working key (WK, 16 bytes): skip the ladder and
                             use this key directly''')
    parser.add_argument('--uuid', default=None, metavar='UUID',
                        help='''UNIQUE_TA: TA UUID in canonical 8-4-4-4-12
                                form (or 32 hex digits). Becomes const_data in
                                TEE_UUID memory layout, as pta/system.c does.''')
    parser.add_argument('--cid', type=hex_parse, default=None, metavar='HEX',
                        help='''RPMB: eMMC/UFS card ID (16 bytes, hex). Becomes
                                const_data; --rpmb-emmc still masks PRV/CRC.''')
    parser.add_argument('--ta-sign-key', default=None, metavar='PEM',
                        help='''TA signing key whose RSA modulus is used as
                                const_data (TA_ENC), default: keys/default_ta.pem''')
    parser.add_argument('--rpmb-emmc', action='store_true', default=False,
                        help='''RPMB device is eMMC: mask the CID PRV/CRC fields
                                before deriving, as tee_rpmb_fs.c does. A UFS
                                identifier is used as-is (default)''')
    parser.add_argument('--num-bytes', type=int, default=32,
                        help='Subkey length in bytes (default: 32)')
    parser.add_argument('--quiet', action='store_true', default=False,
                        help='Gives only the hexstring of the subkey')
    parser.add_argument('--selftest', action='store_true', default=False,
                        help='''Run the built-in KATs (RFC 4493 CMAC, KDF
                                layout, eks order) and exit''')

    return parser.parse_args()


def ladder(huk, eks):
    wk = huk
    for i in range(0, len(eks), 16):
        wk = aes_ecb(wk, eks[i:i + 16], decrypt=True)
    return wk


def shift(l):
    bit = 0
    o = bytearray(16)
    for i in range(15, -1, -1):
        o[i] = ((l[i] << 1) | bit) & 0xff
        bit = (l[i] & 0x80) >> 7
    if l[0] & 0x80:
        o[15] ^= 0x87
    return bytes(o)


def cmac(key, msg):
    k1 = shift(aes_ecb(key, bytes(16)))
    k2 = shift(k1)
    n = (len(msg) + 15) // 16 or 1
    full = len(msg) % 16 == 0 and len(msg) > 0
    last = bytearray(16)
    if full:
        last[:] = msg[(n - 1) * 16:]
    else:
        tail = msg[(n - 1) * 16:]
        last[:len(tail)] = tail
        last[len(tail)] = 0x80
    chain = bytes(16)
    for i in range(n - 1):
        block = msg[i * 16:(i + 1) * 16]
        chain = aes_ecb(key, bytes(a ^ b for a, b in zip(block, chain)))
    block = bytes(a ^ b for a, b in zip(chain, last))
    return aes_ecb(key, bytes(a ^ b for a, b in zip(block, k1 if full else k2)))


def kdf(wk, usage, const_data, subkey_len):
    inp = b'OPTEE-HUK-SUBKEY'
    if const_data:
        inp += const_data + b'\x00'
    inp += USAGES[usage].to_bytes(4, 'little')
    inp += (subkey_len * 8).to_bytes(4, 'big')

    t0 = cmac(wk, inp)
    out = b''
    i = 1
    while len(out) < subkey_len:
        out += cmac(wk, i.to_bytes(4, 'big') + inp + t0)
        i += 1
    return out[:subkey_len]


def selftest():
    # Anchored to published vectors only, so it needs no board and no external
    # file: RFC 4493 CMAC, the SP 800-108 counter wrap (subkey of length 32 >
    # one CMAC), and the K3 eks order.
    rfc_key = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
    rfc = {
        b'':
            'bb1d6929e95937287fa37d129b756746',
        bytes.fromhex('6bc1bee22e409f96e93d7e117393172a'):
            '070a16b46b4d4144f79bdd9dd04a287c',
        bytes.fromhex('6bc1bee22e409f96e93d7e117393172a'
                      'ae2d8a571e03ac9c9eb76fac45af8e51'
                      '30c81c46a35ce411'):
            'dfa66747de9ae63030ca32611497c827',
    }
    checks = [(f'RFC 4493 CMAC {m.hex() or "<empty>"}',
               cmac(rfc_key, m).hex(), v)
              for m, v in rfc.items()]

    # Te200_huk.c takes the RFC 4493 key as its software test key, so these
    # pin the input layout, counter mode and length together.
    wk = rfc_key
    checks += [
        ('KDF(usage=SSK,len=32)',
         kdf(wk, 'SSK', b'', 32).hex(),
         '64d47019415628c21f0d4fd065ef8adfd221e8fc43548931e25989474b2fb37b'),
        ('KDF input layout (T0 over 24 B)',
         cmac(wk, b'OPTEE-HUK-SUBKEY' + (1).to_bytes(4, 'little') +
              (256).to_bytes(4, 'big')).hex(),
         '70df9c4b055b4bae4f83bf52ada06b51'),
        # Regressions that must not silently pass: eks eaten low-to-high
        # (rung order reversed), and the ladder applied one rung short.
        ('eks order ek3..ek1',
         ladder(bytes.fromhex('73adfb0ce813ae47196f45eae7254c41'),
                K3_EKS).hex(),
         '7b34fc15084b9cf9853bc86f4d15b74e'),
        ('ladder(HUK) != 2-rung(likely bug)',
         ladder(bytes.fromhex('73adfb0ce813ae47196f45eae7254c41'),
                K3_EKS[:32]).hex(),
         'c101d936f5b13856dd220b6a0e3df085'),
    ]

    failed = 0
    for name, got, want in checks:
        ok = got == want
        failed += not ok
        print(f'{"PASS" if ok else "FAIL"} {name}')
        if not ok:
            print(f'     got {got}\n     want {want}')
    print(f'---\n{len(checks) - failed}/{len(checks)} KATs passed')
    return failed


def main():
    args = get_args()

    if args.selftest:
        sys.exit(selftest())

    if not args.usage:
        print('--usage is required', file=sys.stderr)
        sys.exit(1)
    if not args.huk and not args.root_key:
        print('--huk or --root-key is required', file=sys.stderr)
        sys.exit(1)

    if args.huk:
        if len(args.huk) != 16:
            print(f'Invalid HUK length, expected 16 bytes got {len(args.huk)}',
                  file=sys.stderr)
            sys.exit(1)
        if not args.eks:
            print('--eks is required with --huk', file=sys.stderr)
            sys.exit(1)
        wk = ladder(args.huk, args.eks)
    else:
        if len(args.root_key) not in (16, 32):
            print('Invalid root key length, expected 16 or 32 bytes',
                  file=sys.stderr)
            sys.exit(1)
        wk = args.root_key

    if args.eks and len(args.eks) != 48:
        print(f'Invalid eks length, expected 48 bytes got {len(args.eks)}',
              file=sys.stderr)
        sys.exit(1)

    if args.usage == 'UNIQUE_TA':
        if not args.uuid:
            print('UNIQUE_TA needs --uuid <TA UUID>', file=sys.stderr)
            sys.exit(1)
        # pta/system.c hashes the caller TA's UUID; take it from the canonical
        # form rather than the memory bytes.
        const_data = uuid_bytes(args.uuid)
    elif args.usage == 'RPMB':
        if not args.cid:
            print('RPMB needs --cid <16-byte card ID hex>', file=sys.stderr)
            sys.exit(1)
        if len(args.cid) != 16:
            print(f'RPMB --cid must be 16 bytes, got {len(args.cid)}',
                  file=sys.stderr)
            sys.exit(1)
        # tee_rpmb_fs.c masks the PRV (product revision) and CRC7 fields of an
        # eMMC CID before handing it to the KDF; UFS has no such mutable
        # fields, so its raw identifier is used as-is.
        const_data = args.cid
        if args.rpmb_emmc:
            const_data = bytearray(const_data)
            const_data[9] = 0
            const_data[15] = 0
    elif args.usage == 'TA_ENC':
        # otp_stubs.c hands the TA signing pubkey as const_data, so the caller
        # names a key file instead of computing the modulus.
        const_data = pem_to_modulus(
            args.ta_sign_key or 'keys/default_ta.pem')
    else:
        # SSK and DIE_ID pass no const_data.
        const_data = b''

    subkey = kdf(wk, args.usage, bytes(const_data), args.num_bytes)

    if args.quiet:
        print(subkey.hex())
        return

    if args.huk:
        print(f'HUK:      {args.huk.hex()} length {len(args.huk)}')
        print(f'eks:      {args.eks.hex()} length {len(args.eks)}')
    else:
        print(f'WK:       {args.root_key.hex()} length {len(args.root_key)}')
    print(f'usage:    {args.usage}')
    print(f'subkey:   {subkey.hex()}')
    print(f'          length {len(subkey)}')


if __name__ == "__main__":
    main()
