#!/usr/bin/env bash
# Availability of the unused filesystem and hardware kernel modules.
# shellcheck shell=bash

cis_register 'cramfs kernel module is not available' cis_check_module_unavailable cramfs
cis_register 'freevxfs kernel module is not available' cis_check_module_unavailable freevxfs
cis_register 'hfs kernel module is not available' cis_check_module_unavailable hfs
cis_register 'hfsplus kernel module is not available' cis_check_module_unavailable hfsplus
cis_register 'jffs2 kernel module is not available' cis_check_module_unavailable jffs2
cis_register 'overlay kernel module is not available' cis_check_module_unavailable overlay
cis_register 'squashfs kernel module is not available' cis_check_module_unavailable squashfs
cis_register 'udf kernel module is not available' cis_check_module_unavailable udf
cis_register 'firewire-core kernel module is not available' cis_check_module_unavailable firewire-core
cis_register 'usb-storage kernel module is not available' cis_check_module_unavailable usb-storage
