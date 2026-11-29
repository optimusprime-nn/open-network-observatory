{#
 # Copyright (C) 2026 Open Network Observatory contributors
 # SPDX-License-Identifier: Apache-2.0
 #}

<script>
    $(document).ready(function() {
        updateServiceControlUI('ono');

        function setRow(id, text, ok) {
            const cell = $('#' + id);
            cell.text(text);
            cell.toggleClass('text-success', ok === true).toggleClass('text-danger', ok === false);
        }

        function refreshStatus() {
            ajaxGet('/api/ono/service/version', {}, function(data) {
                setRow('ono_plugin_version', data && data.plugin ? data.plugin : '-');
            });
            ajaxGet('/api/ono/service/status', {}, function(data) {
                setRow('ono_service', data && data.status ? data.status : 'unknown', data && data.status === 'running');
            });
            ajaxGet('/api/ono/service/health', {}, function(data) {
                if (!data || !data.reachable) {
                    setRow('ono_health', '{{ lang._("not reachable") }}' + (data && data.error ? ' (' + data.error + ')' : ''), false);
                    setRow('ono_version', '-');
                    setRow('ono_uptime', '-');
                    return;
                }
                const h = data.data || {};
                setRow('ono_health', 'HTTP ' + data.http_status + (h.status ? ', ' + h.status : ''), data.http_status === 200);
                setRow('ono_version', h.version !== undefined && h.version !== null ? String(h.version) : '-');
                setRow('ono_uptime', h.uptime_s !== undefined && h.uptime_s !== null ? String(h.uptime_s) + ' s' : '-');
            });
            ajaxGet('/api/ono/service/stats', {}, function(data) {
                if (!data || !data.reachable) {
                    $('#ono_stats').text('{{ lang._("Statistics unavailable while the daemon is not reachable.") }}');
                } else if (data.http_status !== 200) {
                    $('#ono_stats').text('HTTP ' + data.http_status + (data.http_status === 401 ? ' - {{ lang._("token rejected") }}' : ''));
                } else {
                    $('#ono_stats').text(JSON.stringify(data.data, null, 2));
                }
            });
        }

        ajaxGet('/api/ono/service/endpoint', {}, function(ep) {
            const port = ep.port;
            let host = null;
            if (ep.mode === 'any') {
                host = window.location.hostname;
            } else if (ep.mode === 'address') {
                host = ep.address;
            }
            if (host !== null && host.indexOf(':') !== -1 && host.charAt(0) !== '[') {
                host = '[' + host + ']';
            }
            if (host === null) {
                $('#ono_ui_note').text(
                    '{{ lang._("The ONO web UI listens on a loopback address and cannot be opened from this browser. Use an SSH tunnel (ssh -L 8787:127.0.0.1:%s root@firewall, then https://127.0.0.1:8787/ with HTTPS on, the default) or set a LAN listen address and a token under Settings.") }}'
                        .replace('%s', port)
                );
                return;
            }
            const url = (ep.tls ? 'https://' : 'http://') + host + ':' + port + '/';
            // A new tab, not a frame: the OPNsense GUI's own security policy
            // blocks embedding other sites, and the ONO UI keeps its token
            // per address, which a frame would partition per embedder.
            $('#ono_ui_link').attr('href', url).text(url);
            $('#ono_ui_open').attr('href', url);
            $('#ono_ui_box').show();
            if (ep.token_set) {
                $('#ono_ui_token').text(ep.tls
                    ? '{{ lang._("The ONO UI asks for the API token once and keeps it in that browser, for the ONO address (not for OPNsense). It is sent over HTTPS.") }}'
                    : '{{ lang._("The ONO UI asks for the API token once and keeps it in that browser, for the ONO address (not for OPNsense). It is sent over plain HTTP: turn on HTTPS under Settings.") }}'
                ).show();
            }
        });

        $('#checkAct').click(function() {
            $('#checkAct_progress').addClass('fa fa-spinner fa-pulse');
            ajaxCall('/api/ono/service/check', {}, function(data) {
                $('#checkAct_progress').removeClass('fa fa-spinner fa-pulse');
                $('#ono_check').text(data && data.output ? data.output : '').show();
                $('#ono_check').toggleClass('text-danger', !(data && data.status === 'ok'));
            });
        });

        $('#refreshAct').click(refreshStatus);
        refreshStatus();
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    <div class="table-responsive">
        <table class="table table-striped table-condensed" style="table-layout: fixed; width: 100%;">
            <colgroup><col style="width: 22%;"><col></colgroup>
            <thead>
                <tr><th colspan="2">{{ lang._('Status') }}</th></tr>
            </thead>
            <tbody>
                <tr><td>{{ lang._('Service') }}</td><td id="ono_service">...</td></tr>
                <tr><td>{{ lang._('Health (GET /api/v1/health)') }}</td><td id="ono_health">...</td></tr>
                <tr><td>{{ lang._('ONO version') }}</td><td id="ono_version">...</td></tr>
                <tr><td>{{ lang._('Plugin version') }}</td><td id="ono_plugin_version">...</td></tr>
                <tr><td>{{ lang._('Uptime') }}</td><td id="ono_uptime">...</td></tr>
                <tr>
                    <td>{{ lang._('Statistics (GET /api/v1/stats)') }}</td>
                    <td><pre id="ono_stats" style="max-height: 20em; overflow: auto; margin: 0; white-space: pre-wrap; word-break: break-word;">...</pre></td>
                </tr>
            </tbody>
        </table>
    </div>
    <div class="col-md-12">
        <button class="btn btn-default" id="refreshAct" type="button">{{ lang._('Refresh') }}</button>
        <button class="btn btn-default" id="checkAct" type="button">{{ lang._('Check configuration') }} <i id="checkAct_progress"></i></button>
        <pre id="ono_check" style="display: none; margin-top: 1em; white-space: pre-wrap; word-break: break-word;"></pre>
    </div>
</div>

<div class="content-box" style="padding: 1em; margin-top: 1em;">
    <h3 style="margin-top: 0;">{{ lang._('ONO web UI') }}</h3>
    <p id="ono_ui_note"></p>
    <div id="ono_ui_box" style="display: none;">
        <p><a id="ono_ui_open" class="btn btn-primary" target="_blank" rel="noopener noreferrer"><i class="fa fa-external-link"></i> {{ lang._('Open the ONO web UI') }}</a></p>
        <p>{{ lang._('Address:') }} <a id="ono_ui_link" target="_blank" rel="noopener noreferrer"></a></p>
        <p id="ono_ui_token" style="display: none;"></p>
    </div>
</div>
