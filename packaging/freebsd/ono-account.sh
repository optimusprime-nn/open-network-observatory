# SPDX-License-Identifier: Apache-2.0
#
# Creates or repairs the "ono" user and group. Sourced by the rc.d script
# (before every start) and copied into the package's install scripts.
#
# The ids are kept below 1000: OPNsense owns every user and group with an id
# of 2000 or more and rebuilds them from its own configuration at boot and
# whenever its accounts change, which deletes an "ono" group that pw(8) had
# numbered 2000. ONO_ACCOUNT_FIRST is tried first, then the next free id up to
# 999 that is free as both a uid and a gid.
#
# Usage: ono_account [rootdir]   ("" or "/" for the running system)
# Prints what it changed; returns non-zero if it could not fix the account.

ONO_ACCOUNT_FIRST=787

ono_account()
{
	_r="${1:-}"
	_pw="/usr/sbin/pw"
	[ -n "${_r}" ] && [ "${_r}" != "/" ] && _pw="${_pw} -R ${_r}"

	_gid=$(${_pw} groupshow ono 2>/dev/null | cut -d: -f3)
	_uline=$(${_pw} usershow ono 2>/dev/null)
	_uid=$(echo "${_uline}" | cut -d: -f3)
	_ugid=$(echo "${_uline}" | cut -d: -f4)
	_changed=0

	if [ -z "${_gid}" ] || [ "${_gid}" -ge 1000 ]; then
		_new=$(ono_account_free_id "${_pw}" "${_uid}") || {
			echo "ono: no free id below 1000 for group ono" >&2
			return 1
		}
		if [ -z "${_gid}" ]; then
			echo "Creating group 'ono' (gid ${_new})."
			${_pw} groupadd ono -g "${_new}" || return 1
		else
			echo "Moving group 'ono' from gid ${_gid} to ${_new}."
			${_pw} groupmod ono -g "${_new}" || return 1
		fi
		_gid="${_new}"
		_changed=1
	fi

	if [ -z "${_uline}" ]; then
		_new=$(ono_account_free_id "${_pw}" "" "${_gid}") || {
			echo "ono: no free id below 1000 for user ono" >&2
			return 1
		}
		echo "Creating user 'ono' (uid ${_new})."
		${_pw} useradd ono -u "${_new}" -g ono -c "Open Network Observatory" \
		    -d /var/db/ono -s /usr/sbin/nologin -h - || return 1
		_changed=1
	elif [ "${_uid}" -ge 1000 ]; then
		_new=$(ono_account_free_id "${_pw}" "" "${_gid}") || {
			echo "ono: no free id below 1000 for user ono" >&2
			return 1
		}
		echo "Moving user 'ono' from uid ${_uid} to ${_new}."
		${_pw} usermod ono -u "${_new}" -g ono || return 1
		_changed=1
	elif [ "${_ugid}" != "${_gid}" ]; then
		${_pw} usermod ono -g ono || return 1
		_changed=1
	fi

	if [ "${_changed}" = 1 ]; then
		# Files keep the old numeric ids: hand them to the new account.
		[ -d "${_r}/var/db/ono" ] && chown -R ono:ono "${_r}/var/db/ono"
		_etc="${_r}${PKG_PREFIX:-/usr/local}/etc/ono"
		[ -d "${_etc}" ] && chgrp -R ono "${_etc}"
	fi
	return 0
}

# Prints an id below 1000 that is free as both a uid and a gid. $2 is an id
# that may already belong to the ono user (reusable as its gid), $3 one that
# may already belong to the ono group (reusable as its uid).
ono_account_free_id()
{
	_p="$1"
	for _want in "$2" "$3"; do
		if [ -n "${_want}" ] && [ "${_want}" -lt 1000 ] && [ "${_want}" -ge 100 ]; then
			_ok=1
			_g=$(${_p} groupshow -g "${_want}" 2>/dev/null | cut -d: -f1)
			[ -n "${_g}" ] && [ "${_g}" != "ono" ] && _ok=0
			_u=$(${_p} usershow -u "${_want}" 2>/dev/null | cut -d: -f1)
			[ -n "${_u}" ] && [ "${_u}" != "ono" ] && _ok=0
			[ "${_ok}" = 1 ] && { echo "${_want}"; return 0; }
		fi
	done
	_id="${ONO_ACCOUNT_FIRST}"
	while [ "${_id}" -lt 1000 ]; do
		if ! ${_p} groupshow -g "${_id}" >/dev/null 2>&1 &&
		    ! ${_p} usershow -u "${_id}" >/dev/null 2>&1; then
			echo "${_id}"
			return 0
		fi
		_id=$((_id + 1))
	done
	return 1
}
