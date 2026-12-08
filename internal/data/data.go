// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package data

//////////////////////////////////////////////////////////////////////
/// Vendor key
//////////////////////////////////////////////////////////////////////

const VendorPubKeys = `14274d3570097aea209af1c23b64aa439a4d0d32c62735c5f6d6a29600c9a275 verisigner-v0.0.3 f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142`

// Test vendor key.
// const VendorPubKeys = `50d9a125f51d85ffa1fb12011bdae05d39e03cda2a35d0daf3077072daabbb10 verisigner-v0.0.3 f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142`

//////////////////////////////////////////////////////////////////////
/// Sigsum
//////////////////////////////////////////////////////////////////////

// The embedded Sigsum submit key configuration is made up:
// - name of the submit key
// - key in SSH form
// - name and tag of submit signing app
// - submit signing app SHA-256 digest
// - start time
// - end time

// const SigsumConf = `
// # This Sigsum submit key is the exact same key as the first vendor pubkey above
// tillitis-sigsum1
// ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIONFrsjCVeDB3KwJVsfr/kphaZZZ9Sypuu42ahZBjeya sigsum key
// verisigner-v0.0.3
// f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142
// `

// // Test Sigsum submit key corresponding to verisigner-0.3 running on QEMU with test UDS.
// const SigsumConf = `
// tillitis-sigsum-test
// ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFDZoSX1HYX/ofsSARva4F054DzaKjXQ2vMHcHLaq7sQ sigsum key
// verisigner-v0.0.3
// f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142
// 2025-09-16T08:10:33+02:00
// 2125-09-16T08:11:33+02:00
// `

// Test Sigsum submit key corresponding to verisigner-0.3 running on MC's TKey
const SigsumConf = `
tillitis-sigsum-test
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILr61E/1ABXtB+gsEcGpn6kIQk9XxJwUpf5npZak3A8m sigsum key
verisigner-v0.0.3
f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142
2025-09-16T08:10:33+02:00
2125-09-16T08:11:33+02:00

tillitis-sigsum-test2
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGIxrL2xcCxll6Y6YqzzyLPKfdk1FUeV1tvsCwmhpHCV sigsum key
verisigner-v0.0.3
f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142
2025-11-23T00:00:00+01:00
2125-11-23T00:00:00+01:00
`

// Sigsum policy
const PolicyStr = `log 4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6 https://test.sigsum.org/barreleye

witness poc.sigsum.org/nisse 1c25f8a44c635457e2e391d1efbca7d4c2951a0aef06225a881e46b98962ac6c

group  demo-quorum-rule any poc.sigsum.org/nisse
quorum demo-quorum-rule
`

//////////////////////////////////////////////////////////////////////
/// Firmwares
//////////////////////////////////////////////////////////////////////

const FirmwaresConf = `
# The default/qemu UDI0, with firmware from main at
# TK1-24.03 (1c90b1aa3dbfb4e62039683ee6049ae8af608498)
# UDI 00010203
00010203 0010 8 3 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# Firmware from main at
# commit d989890601b749fbba780fcb24dc1d1d99dd7296
073570c0 7357 3 0 7564 df1944097586096071220bb551a4e53dd4bd62662f3842514faba52919ca6dc3733d2f240415be6bdef81ac27e2070aee7a859f0edb6a2ed0469bff183e1ccb8

# Castor pre-production firmware (tk1-q-artifact-builder), tillitis-key1
# d989890601b749fbba780fcb24dc1d1d99dd7296 with the digest of
# tkey-boot-verifier 02441b6 as FLASH_APP_0.
# TK-1Q Castor (tk1-q)
013370c0 1337 3 0 7564 5477f316db75189c5f1ef825696c228cf56df010891f4664f808186adbcda09fd9d5b42e903074da1b51058362f6be7640f65b264f92d3873b9981a224ec6d66

# Castor firmware of TK1-26.12-Castor-RC1 (tk1-q-artifact-builder),
# tillitis-key1 9e0bb48615aa300e867cfa9c2a766b90bf477961 with the digest
# of tkey-boot-verifier 3e1052a24910 as FLASH_APP_0.
# TK-1.1 Castor (tk1-1)
01337100 1337 4 0 7808 ca494f487b06644442b9e1e7e8553187d915b5f4518177010a9167c378c809ae38e1ba9b30e36b0f41829958c29e2b4c3eacc79a3e7d261b04776d1bae15c6d8

# Firmware from main at
# c126199a41149f6284aa9533e72395c978733b44
01337080 1337 2 0 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# First Bellatrix release
01337081 1337 2 1 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# TK1-24.03 (1c90b1aa3dbfb4e62039683ee6049ae8af608498)
01337082 1337 2 2 4160 06d0aafcc763307420380a8c5a324f3fccfbba6af7ff6fe0facad684ebd69dd43234c8531a096c77c2dc3543f8b8b629c94136ca7e257ca560da882e4dbbb025
`
