#!/bin/sh
#
# Copyright (C) 2026 Open Network Observatory contributors
# SPDX-License-Identifier: Apache-2.0
#
# "configctl ono check": validate the generated ono.toml with
# "ono check-config". First output line is "OK" or "ERROR", followed by the
# daemon's messages; always exits 0 so configd returns the text.

BIN=/usr/local/sbin/ono
CONF=/usr/local/etc/ono/ono.toml

if [ ! -x "${BIN}" ]; then
	echo "ERROR"
	echo "${BIN} is not installed (install the ono package)"
	exit 0
fi
if [ ! -f "${CONF}" ]; then
	echo "ERROR"
	echo "${CONF} has not been generated yet (press Apply under Settings)"
	exit 0
fi

if OUT=$("${BIN}" check-config --config "${CONF}" 2>&1); then
	echo "OK"
else
	echo "ERROR"
fi
[ -n "${OUT}" ] && echo "${OUT}"
exit 0
