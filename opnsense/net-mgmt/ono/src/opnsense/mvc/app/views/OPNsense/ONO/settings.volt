{#
 # Copyright (C) 2026 Open Network Observatory contributors
 # SPDX-License-Identifier: Apache-2.0
 #}

<script>
    $(document).ready(function() {
        const forms = ['frm_general', 'frm_netflow', 'frm_discovery', 'frm_snmp', 'frm_proxmox', 'frm_storage', 'frm_alerts'];
        const dataMap = {};
        forms.forEach(function(id) { dataMap[id] = '/api/ono/settings/get'; });

        mapDataToFormUI(dataMap).done(function() {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            updateServiceControlUI('ono');
        });

        // All tabs write into the same model: save them one after another and
        // only reconfigure when every form validated.
        function saveAll() {
            const dfObj = $.Deferred();
            let i = 0;
            const next = function() {
                if (i >= forms.length) {
                    dfObj.resolve();
                    return;
                }
                const formId = forms[i++];
                saveFormToEndpoint('/api/ono/settings/set', formId, next, true, function() {
                    $('#maintabs a[href="#' + formId.replace('frm_', 'tab_') + '"]').tab('show');
                    dfObj.reject();
                });
            };
            next();
            return dfObj;
        }

        $('#reconfigureAct').SimpleActionButton({
            onPreAction: saveAll,
            onAction: function() {
                updateServiceControlUI('ono');
            }
        });

        // Keep the selected tab across reloads.
        if (window.location.hash !== '') {
            $('a[href="' + window.location.hash + '"]').click();
        }
        $('.nav-tabs a').on('shown.bs.tab', function(e) {
            history.pushState(null, null, e.target.hash);
        });
    });
</script>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#tab_general">{{ lang._('General') }}</a></li>
    <li><a data-toggle="tab" href="#tab_netflow">{{ lang._('NetFlow') }}</a></li>
    <li><a data-toggle="tab" href="#tab_discovery">{{ lang._('Discovery') }}</a></li>
    <li><a data-toggle="tab" href="#tab_snmp">{{ lang._('SNMP') }}</a></li>
    <li><a data-toggle="tab" href="#tab_proxmox">{{ lang._('Proxmox') }}</a></li>
    <li><a data-toggle="tab" href="#tab_storage">{{ lang._('Storage') }}</a></li>
    <li><a data-toggle="tab" href="#tab_alerts">{{ lang._('Alerts') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="tab_general" class="tab-pane fade in active">
        {{ partial('layout_partials/base_form', ['fields': generalForm, 'id': 'frm_general']) }}
    </div>
    <div id="tab_netflow" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': netflowForm, 'id': 'frm_netflow']) }}
    </div>
    <div id="tab_discovery" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': discoveryForm, 'id': 'frm_discovery']) }}
    </div>
    <div id="tab_snmp" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': snmpForm, 'id': 'frm_snmp']) }}
    </div>
    <div id="tab_proxmox" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': proxmoxForm, 'id': 'frm_proxmox']) }}
    </div>
    <div id="tab_storage" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': storageForm, 'id': 'frm_storage']) }}
    </div>
    <div id="tab_alerts" class="tab-pane fade in">
        {{ partial('layout_partials/base_form', ['fields': alertsForm, 'id': 'frm_alerts']) }}
    </div>
</div>

{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/ono/service/reconfigure', 'data_service_widget': 'ono'}) }}
