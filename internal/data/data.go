// SPDX-FileCopyrightText: 2025 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package data

//////////////////////////////////////////////////////////////////////
/// Vendor key
//////////////////////////////////////////////////////////////////////

const VendorPubKeys = `14274d3570097aea209af1c23b64aa439a4d0d32c62735c5f6d6a29600c9a275 verisigner-v0.0.3 f8ecdcda53a296636a0297c250b27fb649860645626cc8ad935eabb4c43ea3e1841c40300544fade4189aa4143c1ca8fe82361e3d874b42b0e2404793a170142`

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

// Test Sigsum submit, DJ's key
const SigsumConf = `
tillitis-sigsum-test
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM7Wp8tLcGTu7w1NKAdnvMxfffNPLIVbR/R9HFajbBai sigsum key
signer-v1.0.1
cd3c4f433f84648428113bd0a0cc407b2150e925a51b478006321e5a903c1638ce807138d1cc1f8f03cfb6236a87de0febde3ce0ddf177208e5483d1c169bac4
2025-09-16T08:10:33+02:00
2125-09-16T08:11:33+02:00
`

const PolicyName = "sigsum-generic-2025-1"

const AppVendorSerial = "c23e9662_91d3_4dc9_9d54_6c812fc235d8"

//////////////////////////////////////////////////////////////////////
/// Firmwares
//////////////////////////////////////////////////////////////////////

const FirmwaresConf = `
# The default/qemu UDI0, with firmware from main at
# TK1-24.03 (1c90b1aa3dbfb4e62039683ee6049ae8af608498)
# UDI 00010203
00010203 0010 8 3 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# Firmware from main at
# c126199a41149f6284aa9533e72395c978733b44
01337080 1337 2 0 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# First Bellatrix release
01337081 1337 2 1 4192 3769540390ee3d990ea3f9e4cc9a0d1af5bcaebb82218185a78c39c6bf01d9cdc305ba253a1fb9f3f9fcc63d97c8e5f34bbb1f7bec56a8f246f1d2239867b623

# TK1-24.03 (1c90b1aa3dbfb4e62039683ee6049ae8af608498)
01337082 1337 2 2 4160 06d0aafcc763307420380a8c5a324f3fccfbba6af7ff6fe0facad684ebd69dd43234c8531a096c77c2dc3543f8b8b629c94136ca7e257ca560da882e4dbbb025
`
