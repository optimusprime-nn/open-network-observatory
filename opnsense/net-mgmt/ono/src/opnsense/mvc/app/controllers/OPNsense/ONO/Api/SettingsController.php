<?php

/*
 * Copyright (C) 2026 Open Network Observatory contributors
 * SPDX-License-Identifier: Apache-2.0
 */

namespace OPNsense\ONO\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

/**
 * GET  /api/ono/settings/get
 * POST /api/ono/settings/set   (payload {"ono": {...}})
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'ono';
    protected static $internalModelClass = 'OPNsense\ONO\General';
}
