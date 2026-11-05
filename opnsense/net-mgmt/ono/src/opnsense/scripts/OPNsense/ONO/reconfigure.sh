#!/bin/sh
#
# Copyright (C) 2026 Open Network Observatory contributors
# SPDX-License-Identifier: Apache-2.0
#
# "configctl ono reconfigure": regenerate ono.toml and /etc/rc.conf.d/ono from
# /conf/config.xml, then restart or stop the daemon to match ono_enable.
# The web UI's Apply button does the same steps through
# ApiMutableServiceControllerBase::reconfigureAction.

SCRIPTS=/usr/local/opnsense/scripts/OPNsense/ONO

"${SCRIPTS}/service.sh" stop || exit 1
/usr/local/sbin/configctl template reload OPNsense/ONO || exit 1

ono_enable="NO"
if [ -f /etc/rc.conf.d/ono ]; then
	. /etc/rc.conf.d/ono
fi

case "${ono_enable}" in
[Yy][Ee][Ss])
	exec "${SCRIPTS}/service.sh" start
	;;
*)
	exit 0
	;;
esac
