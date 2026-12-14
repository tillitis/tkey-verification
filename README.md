# Tillitis TKey Verification System

`tkey-verification` and its associated programs are tools used for
signing a TKey identity and verifying that the same TKey still has the
same identity later. See [Design of the TKey verification
process](doc/design.md) for all the details.

The verification of this identity does not prove that the TKey hasn't
been tampered with, only that the identity of an app running on it is
the same and, to a lesser degree, that it still runs the same
firmware.

_Note well_: If your TKey wasn't provisioned by Tillitis, and instead
by another "vendor" like your IT department, you will need to run
their version of the `tkey-verify` program instead of this one.

## Installation

[Official
instructions](https://www.tillitis.se/applications/tkey-device-verification/)
on Tillitis' web.

There are three programs:

- `tkey-verification`: Used during provisioning by the vendor.
- `tkey-sigsum-submit`: Used for submitting signed requests to a Sigsum
  log by the vendor.
- `tkey-verify`: Used to verify a Tillitis TKey.

You can download releases of the tools at:

<https://github.com/tillitis/tkey-verification/releases>

Or use `go install`. If you're an end user you probably only want
`tkey-verify`, like this:

```text
$ go install github.com/tillitis/tkey-verification/cmd/tkey-verify@latest
```

If you want to build static binaries from source running `make` or
`make podman` using our tkey-builder OCI image should suffice, but
note [Releases of tkey-verification and reproducible
builds](#releases-of-tkey-verification-and-reproducible-builds) below.

## Usage by end user

For the typical end user with network access, insert the TKey and run:

```text
$ tkey-verify
```

For more advanced use, see the man page in `doc/tkey-verify.1`.

## Usage by vendor

For use during provisioning, use the `tkey-verification` and
`tkey-sigsum-submit` programs. See the man pages in
`doc/tkey-verification.1` and `doc/tkey-sigsum-submit.1` for details.

`tkey-verification` can be used with the _sign_ command. This will
automatically detect the TKey to sign and the TKey to sign with. It
will produce a submission file with a signed request to log to a
Sigsum transparency log.

Use `tkey-sigsum-submit` to submit the submission files to the log,
collect Sigsum proofs, and to produce verification files.

The logs are the ones in the embedded Sigsum policy,
`sigsum-generic-2025-1`. For their rate limits, `tkey-sigsum-submit`
sends Sigsum submit tokens from a file, `--tokens FILE`, made with
`tkey-verification sign-tokens`. See the
[Sigsum documentation](https://www.sigsum.org/) for submit tokens and
rate limits.

`sign-tokens` signs a token for each log in the policy with the
rate-limit key: the key of `signer-v1.0.1`, loaded with a USS, on the
app vendor TKey. It only signs with the TKey with the app vendor TKey's
USB serial number, `AppVendorSerial` in `internal/data/data.go`, with
"-" and "_" between the groups the same, as in `activeserial` and
`ignoreserials`, never
the Sigsum vendor TKey. It writes the tokens to a new file and prints
the DNS record with the rate-limit public key:

```text
$ tkey-verification sign-tokens --domain sigsum.tillitis.se --tokens sigsum-tokens
Signing the submit tokens with signer-v1.0.1 on the TKey with UDI ...
Wrote the submit tokens for the 2 logs of the policy sigsum-generic-2025-1 to sigsum-tokens
The logs look up the rate-limit key in this DNS record:
_sigsum_v1.sigsum.tillitis.se. IN TXT "..."
```

Publish the DNS record, and give the tokens file to
`tkey-sigsum-submit`, which checks that it has a valid token for every
log in the policy before submitting.

Finally, publish the verification files at the URL `tkey-verify` uses.
For Tillitis, this is:

<https://tkey.tillitis.se/verify/UDI-in-hex>

like this:

<https://tkey.tillitis.se/verify/0133708100000002>

This diagram contains an overview of how data flows during provisioning at
Tillitis:

![Data flow during provisioning](signing-procedure.svg)

**Note well**: The "Provisioning Station" and the "Signing Server" is
now the same machine and even the same process, but conceptually the
diagram is still correct.

## Test setup

You need two TKeys. They will be autodetected using USB, so you need
two physical TKeys. You can't use QEMU. One is used for Sigsum
signing. The other is a new TKey that you want to authenticate.

```text
./tkey-verification sign
Loading device app built from tag:verisigner-v0.0.3 hash:f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142… ...
Authenticating 68de5d27-e223-4874-bc76-a54d6e84068f on /dev/ttyACM1
TKey UDI: 0x073570c004050607(BE) VendorID: 0x7357 ProductID: 3 ProductRev: 0
TKey firmware with size:7564 and verified hash:df1944097586096071220bb551a4e53d…
Going to sign for TKey with UDI:073570c004050607(BE) apptag:signer-tkey-verification-2 apphash:fd1bb113cad8373d3fef85ffbc5ff4bd…
Sigsum signing: tillitis-sigsum-test using app verisigner-v0.0.3: bafad44ff50015ed07e82c11c1a99fa908424f57c49c14a5fe67a596a4dc0f26
  Valid: 2025-09-16T08:10:33+02:00 - 2125-09-16T08:11:33+02:00
```

The submit request file is now under `signatures` with a filename
generated from the Unique Device Identifier, typically something like
`0133704100000015` if from Tillitis, but `073570c004050607` if the
bitstream has been built directly from
[tillitis-key1](https://github.com/tillitis/tillitis-key1).

To submit the TKey Identity using the submit request file, first
create two empty directories to hold the processed submit request file
and the generated verification file. Then run `tkey-sigsum-submit`:

```text
$ mkdir processed-submissions
$ mkdir verifications
$ ./tkey-sigsum-submit -m signatures -n processed-submissions -d verifications -t sigsum-tokens
2025/05/04 12:04:34 [INFO] Attempting to submit checksum#1 to log: https://seasalp.glasklar.is
2025/05/04 12:04:35 [INFO] Attempting to retrieve proof for checksum#1
```

There should now be a verification file in the `verifications` directory.

Before trying to verify you need to remove and re-insert the device
under verification to get it back to firmware mode.

Tillitis's own location for verification files and vendor ID are
constants in `tkey-verify`:

| _name_          | _value_                          |
| --------------- | -------------------------------- |
| `verifyInfoURL` | <https://www.tillitis.se/verify> |
| `vendorID`      | `0x1337`                         |

See the top of `cmd/tkey-verify/verify.go`.

If you're doing this in a test setup you should probably change this
to something else: the URL to a web server you control (or use `-d`)
and a vendor ID like `0x7357` like the default in `tillitis-key1`.

You can also run `tkey-verify -d verifications` to point to local
verification files in a directory rather than requesting them over the
Internet, but you still have to change `vendorID`:

```text
$ ./tkey-verify -d verifications
TKey UDI: 0x0001020304050607(BE) VendorID: 0x0010 ProductID: 8 ProductRev: 3
Verified Sigsum proof. Submit key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFDZoSX1HYX/ofsSARva4F054DzaKjXQ2vMHcHLaq7sQ sigsum key

TKey is genuine!
```

For the complete set of commands, see the manual pages
[tkey-verify(1)](doc/tkey-verify.1) and
[tkey-verification(1)](doc/tkey-verification.1)

## Maintenance

There are some compiled-in assets. Most of these are in
[internal/data/data.go](internal/data/data.go).

- Application binaries: The device apps used for both vendor signing
  and device authentication. See below how to maintain.

- Vendor public keys: The public key from a vendor TKey used for
  verification. Might be several, including historical keys which are
  _no longer_ used for signing, but still used for verification. See
  the constant `VendorPubKeys`.

- Sigsum configuration including the Sigsum submit keys which replaces
  the old vendor public keys, see the `SigsumConf` constant, and the
  Sigsum policy, `PolicyName`, the name of a builtin policy in
  sigsum-go, currently `sigsum-generic-2025-1`. See [Creating the Sigsum
  keys](#creating-the-sigsum-keys).

- Known firmwares: Expected firmwares for all known TKey models from
  the vendor (first half of the Unique Device Identifier). See the
  `FirmwaresConf` constant.

Commands are responsible for initializing their own assets. For
instance, `tkey-verify` needs all of the above, `sign` needs the
application binaries, the firmwares, and the Sigsum configuration.

## Included device app binaries

The device apps used for signing is included in binary form under
`internal/appbins/bins`. They are stored like this:

- `name-tag`, like `signer-v1.0.1.bin`: the actual device app binary.
- `name-tag.sha512`, like `signer-v1.0.1.bin.sha512`: the SHA-512
  digest of the above file to help ensure we don't make mistakes.

The source code from device app `verisigner` binary included under
`bins` can be found using the `verisigner-` tags in this repo.

The source code for the `signer-*` binaries is from:

<https://github.com/tillitis/tkey-device-signer>

Make reproducible builds of these binaries using the tag and building
with `TKEY_SIGNER_APP_NO_TOUCH=yes`.

To start using a new device app:

- Make sure there is a signed tag on the app's repo.
- Build it in a reproducible way (typically using the tkey-builder OCI
  image) with `TKEY_SIGNER_APP_NO_TOUCH=yes`.
- Copy the binary and the hash digest file to `internal/appbins/bins/`
  with matching names, like `signer-v1.0.1.bin` and the corresponding
  `signer-v1.0.1.bin.sha512`. They are built in during compile time
  and expects this exact name structure.
- Update the `README.md` in bins to document where this device app
  came from.

Then, if this app is meant to be used for signing assertions about new
device:

- Set a new active device app for device authentication in the
  `sign` configuration file by setting the new app's hash in
  `authappdigest`.

## Creating the Sigsum keys

The vendor's public keys are built into the `tkey-verification` and
`tkey-verify` binaries. Look for `SigsumConf` in
`internal/data/data.go`.

For each public key, provide, in this order:

- Name of the key.
- SSH public key corresponding to the private key of that particular
  device running the device app mentioned below.
- Tag of the app to run.
- SHA-512 digest of the device app binary.
- Start time of the key in ISO format like "2025-09-16T08:10:33+02:00".
- End time in ISO formt.

Note that the device app _must_ be known. See [Included device app
binaries](#included-device-app-binaries).

A test vendor key is provided in `internal/data/data.go`. It contains
the default public key of our QEMU emulator, which is generated when
running verisigner v0.0.3.

If you want to use some other key(s), insert the vendor TKey you want
to use, then list the public key of the device app you want to use:

```text
./tkey-verification show-pubkey --app internal/appbins/bins/signer-v1.0.1.bin
Public Key, app tag, and app hash for embedded vendor pubkeys follows on stdout:
03a7bd3be67cb466869904ec14b9974ebcc6e593abdc4151315ace2511b9c94d signer-v1.0.1 cd3c4f433f84648428113bd0a0cc407b2150e925a51b478006321e5a903c1638ce807138d1cc1f8f03cfb6236a87de0febde3ce0ddf177208e5483d1c169bac4
SSH version: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAOnvTvmfLRmhpkE7BS5l068xuWTq9xBUTFaziURuclN sigsum key
```

Enter the SSH key into `SigsumConf` in `internal/data/data.go`. Then
build everything.

To set this Sigsum key to be the active one used for vendor signing,
change `activekey` in the configuration file.

## Example verification and submit request files

- [Verification file](cmd/tkey-sigsum-submit/testdata/0001020304050607-ver-valid).
- [Submission file](cmd/tkey-sigsum-submit/testdata/0001020304050607-subm-valid).

## Releases of tkey-verification and reproducible builds

`tkey-verification` is released with the help of GoReleaser, see
`.goreleaser.yaml` in the root of the repo.

Currently this has to be done on a computer running macOS/Darwin, at
least for Tillitis' official releases. The reason is that `tkeyclient`
needs CGO enabled for Darwin to enumerate USB-devices, and that the
Darwin binary is signed with Tillitis' Apple Developer Certificate,
which at the moment also needs to be done using Darwin. We are looking
into solutions for both those points.

You should be able to build a binary that is a exact copy of our
release binaries if you use the same Go compiler, at least for the
statically linked Linux and Windows binaries.

Please see [the official
releases](https://github.com/tillitis/tkey-verification/releases) for
digests and details about the build environment.

Note that `tar.gz` and such files are not reproducible since they contain
a timestamp.

For the universal Darwin file, the signature produced by Tillitis
needs to be removed before it can be compared to one not built and
released by Tillitis. This can be done using `codesign
--remove-signature path/to/binary`, at least on a Darwin machine.

The releases are published at
<https://github.com/tillitis/tkey-verification/releases> with the
binaries and checksum files.

Release v0.0.2-v0.0.3 were built with `make podman` and the
[release-builds](release-builds) directory contains digests of
released versions.

## Licenses and SPDX tags

Unless otherwise noted, the project sources are copyright Tillitis AB,
licensed under the terms and conditions of the "BSD-2-Clause" license.
See [LICENSE](LICENSE) for the full license text.

Until Nov 6, 2024, the license was GPL-2.0 Only.

Please note that this project embeds binaries that are released under
GPL-2.0 Only, see
[internal/appbins/bins/README.md](internal/appbins/bins/README.md) for
more details.

External source code we have imported are isolated in their own
directories. They may be released under other licenses. This is noted
with a similar `LICENSE` file in every directory containing imported
sources.

The project uses single-line references to Unique License Identifiers
as defined by the Linux Foundation's [SPDX project](https://spdx.org/)
on its own source files, but not necessarily imported files. The line
in each individual source file identifies the license applicable to
that file.

The current set of valid, predefined SPDX identifiers can be found on
the SPDX License List at:

<https://spdx.org/licenses/>

We attempt to follow the [REUSE
specification](https://reuse.software/).
