<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

/**
 * Settings for the ONO daemon. Every field maps to one key of ono.toml
 * (see docs/CONFIG.md); the template OPNsense/ONO/ono.toml renders them.
 */
class General extends BaseModel
{
    /**
     * @param string $address
     * @return bool true for 127.0.0.0/8 and ::1
     */
    public static function isLoopback($address)
    {
        $address = trim((string)$address);
        if ($address === '::1') {
            return true;
        }
        return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false &&
            strpos($address, '127.') === 0;
    }

    /**
     * Cross-field checks the field types cannot express.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        $general = $this->general;
        if (
            $validateFullModel ||
            $general->listen_address->isFieldChanged() ||
            $general->token->isFieldChanged()
        ) {
            if (!self::isLoopback((string)$general->listen_address) && trim((string)$general->token) === '') {
                $messages->appendMessage(new Message(
                    gettext('A token is required when the dashboard listens on a non-loopback address.'),
                    'general.token'
                ));
            }
        }

        $discovery = $this->discovery;
        if ($validateFullModel || $discovery->tcp_ports->isFieldChanged()) {
            foreach (explode(',', (string)$discovery->tcp_ports) as $port) {
                $port = trim($port);
                if ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('"%s" is not a TCP port between 1 and 65535.'), $port),
                        'discovery.tcp_ports'
                    ));
                }
            }
        }

        $snmp = $this->snmp;
        if (
            $validateFullModel ||
            $snmp->v3_user->isFieldChanged() ||
            $snmp->v3_auth_password->isFieldChanged() ||
            $snmp->v3_priv_password->isFieldChanged()
        ) {
            if (trim((string)$snmp->v3_user) !== '') {
                // ONO uses SNMPv3 authPriv only, so both secrets are needed.
                foreach (['v3_auth_password', 'v3_priv_password'] as $field) {
                    if ((string)$snmp->$field === '') {
                        $messages->appendMessage(new Message(
                            gettext('Required when an SNMPv3 user is set (authPriv).'),
                            'snmp.' . $field
                        ));
                    }
                }
            }
        }

        return $messages;
    }
}
