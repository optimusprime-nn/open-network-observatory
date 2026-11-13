#!/bin/sh
#
# Copyright (C) 2026 Open Network Observatory contributors
# SPDX-License-Identifier: Apache-2.0
#
# "configctl ono version": the installed os-ono plugin package version, for
# the Dashboard page (the daemon reports its own version). Prints nothing
# when the package is not registered; always exits 0.

/usr/sbin/pkg query '%v' os-ono 2>/dev/null
exit 0
