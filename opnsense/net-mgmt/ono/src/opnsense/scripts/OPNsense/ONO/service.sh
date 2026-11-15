#!/bin/sh
#
# Copyright (C) 2026 Open Network Observatory contributors
# SPDX-License-Identifier: Apache-2.0
#
# configd wrapper around the rc.d script shipped by the "ono" package.
# Takes one fixed keyword; no user input reaches a shell here.
#
# "status" always prints a line containing "is running" or "not running"
# (what ApiMutableServiceControllerBase::statusAction parses) and exits 0.

RC=/usr/local/etc/rc.d/ono

if [ ! -x "${RC}" ]; then
	case "$1" in
	status)
		echo "ono is not running (the ono package is not installed)"
		exit 0
		;;
	stop)
		exit 0
		;;
	*)
		echo "ono package not installed: ${RC} is missing" >&2
		exit 1
		;;
	esac
fi

case "$1" in
start|restart)
	# The dashboard certificate comes from System: Trust; ONO reads it at
	# start, so refresh the copy first (e.g. after an ACME renewal). A failed
	# export is reported but does not keep ONO from starting.
	/usr/local/opnsense/scripts/OPNsense/ONO/export_cert.php
	/usr/local/opnsense/scripts/OPNsense/ONO/export_proxmox_ca.php
	;;
esac

case "$1" in
start)
	exec "${RC}" start
	;;
stop)
	# Stop even if ono_enable was already switched off.
	if "${RC}" onestatus >/dev/null 2>&1; then
		exec "${RC}" onestop
	fi
	exit 0
	;;
restart)
	exec "${RC}" restart
	;;
status)
	"${RC}" onestatus
	exit 0
	;;
*)
	echo "usage: $0 start|stop|restart|status" >&2
	exit 2
	;;
esac
