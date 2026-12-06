#!/usr/bin/env python3
"""
Build a clean, secilc-verified SELinux Enforcing policy for ColorOS 17 on Redmi Note 14 4G (tanzanite),
strictly based on stock Redmi HyperOS 2 (31.0) vendor SELinux + surgical Oplus/bridge additions.
"""
import pathlib
import re
import shutil
import sys

ROOT = pathlib.Path('/home/dwiprdn/Downloads/MIO-KITCHEN-4.2.1-linux')
REDMI_SE = ROOT / 'redmi_stock/vendor/etc/selinux'
COS_SE = ROOT / 'stock_cos/vendor/etc/selinux'
STAGE = pathlib.Path('/tmp/cos_selinux/staged')

PLAT_FILES = [
    ROOT / 'stock_cos/system/system/etc/selinux/plat_sepolicy.cil',
    ROOT / 'stock_cos/system/system/etc/selinux/mapping/31.0.cil',
    ROOT / 'stock_cos/system/system/etc/selinux/mapping/31.0.compat.cil',
    ROOT / 'stock_cos/system_ext/etc/selinux/system_ext_sepolicy.cil',
    ROOT / 'stock_cos/system_ext/etc/selinux/mapping/31.0.cil',
    ROOT / 'stock_cos/system_ext/etc/selinux/mapping/31.0.compat.cil',
    ROOT / 'stock_cos/product/etc/selinux/product_sepolicy.cil',
    ROOT / 'stock_cos/product/etc/selinux/mapping/31.0.cil',
    REDMI_SE / 'plat_pub_versioned.cil',
    REDMI_SE / 'vendor_sepolicy.cil',
]


def load_known_symbols():
    syms = set()
    for f in PLAT_FILES:
        txt = f.read_text(errors='replace')
        syms.update(re.findall(r'\((?:type|typeattribute|typealias)\s+([^\s\)]+)\)', txt))
        syms.update(re.findall(r'\(typeattributeset\s+([^\s\)]+)\s', txt))
    return syms


# Oplus vendor domains & supporting types we graft cleanly from stock_cos onto redmi_stock 31.0
OPLUS_DOMAINS = [
    # (domain, exec_type, service_type, hwservice_type_or_None, attr_stem)
    ('hal_cryptoeng_oplus', 'hal_cryptoeng_oplus_exec', 'hal_cryptoeng_service', 'hal_cryptoeng_hwservice', 'hal_cryptoeng'),
    ('hal_urcc_default', 'hal_urcc_default_exec', 'hal_urcc_service', None, 'hal_urcc'),
    ('hal_oplus_performance_default', 'hal_oplus_performance_default_exec', 'hal_oplus_performance_service', None, 'hal_oplus_performance'),
    ('hal_oplus_touch_aidl_default', 'hal_oplus_touch_aidl_default_exec', 'hal_oplus_touch_aidl_service', None, 'hal_oplus_touch_aidl'),
    ('hal_charger_oplus', 'hal_charger_oplus_exec', 'hal_charger_service', 'hal_charger_hwservice', 'hal_charger'),
    ('oplus_orms_aidl_service', 'oplus_orms_aidl_service_exec', 'oplus_orms_aidl_hal_service', 'halService_orms_hwservice', 'oplus_hal_orms'),
    ('hal_oplus_powermonitor_default', 'hal_oplus_powermonitor_default_exec', 'hal_oplus_powermonitor_service', None, 'hal_oplus_powermonitor'),
    ('oplus_hal_displaypanelfeature', 'oplus_hal_displaypanelfeature_exec', 'oplus_hal_displaypanel_service', 'oplus_hal_displaypanel_hwservice', 'hal_displaypanelfeature'),
    ('hal_project_oplus_aidl', 'hal_project_oplus_aidl_exec', 'hal_project_aidl_service', None, 'hal_project'),
    ('hal_oplus_nfc_default', 'hal_oplus_nfc_default_exec', 'hal_oplus_nfc_service', None, 'hal_oplus_nfc'),
    ('hal_nfcextns_default', 'hal_nfcextns_default_exec', 'hal_nfcextns_service', None, 'hal_nfcextns'),
    ('oplus_hal_engineer_default', 'oplus_hal_engineer_default_exec', 'oplus_hal_engineer_service', None, 'oplus_hal_engineer'),
]

EXTRA_TYPES = {
    'cryptoeng_data_file': ['file_type', 'data_file_type', 'vendor_data_file_type'],
    'urcc_data_file': ['file_type', 'data_file_type', 'vendor_data_file_type'],
    'oplus_performance_proc': ['fs_type', 'proc_type'],
    'oplus_project_proc': ['fs_type', 'proc_type'],
    'oplus_addon_data_file': ['file_type', 'data_file_type'],
    'vendor_oplus_performance_shell': ['domain'],
    'vendor_oplus_performance_shell_exec': ['file_type', 'vendor_file_type', 'exec_type'],
    'oplus_dnsproxyd_socket': ['file_type', 'coredomain_socket', 'mlstrustedobject'],
    # Property types:
    # vendor_cos_bridge_prop: readable by all bridges/system, writable by shell/init/vendor_init
    'vendor_cos_bridge_prop': ['property_type', 'vendor_property_type', 'vendor_public_property_type'],
    # vendor_oplus_prop: Oplus vendor properties (ro.vendor.oplus.*, vendor.oplus.*, persist.vendor.oplus.*, ro.odm.*)
    'vendor_oplus_prop': ['property_type', 'vendor_property_type', 'vendor_public_property_type'],
}


def build_oplus_cil(known_31):
    lines = []
    a = lines.append
    a('; ============================================================================')
    a('; ColorOS 17 Port Enforcing SELinux Policy Appendix (Stock Redmi 31.0 Base)')
    a('; Generated cleanly for Redmi Note 14 4G (tanzanite, MT6789)')
    a('; ============================================================================')
    a('')

    # Verify which property attributes exist in 31.0
    prop_attrs_avail = [x for x in ('property_type', 'vendor_property_type', 'vendor_public_property_type', 'vendor_internal_property_type') if x in known_31]
    print(f"Available property attributes in 31.0: {prop_attrs_avail}")

    # 1. Declare all new types & roles & attribute memberships
    for tname, attrs in EXTRA_TYPES.items():
        if tname in known_31:
            continue
        a(f'(type {tname})')
        a(f'(roletype object_r {tname})')
        for attr in attrs:
            if attr in known_31:
                a(f'(typeattributeset {attr} ({tname}))')
    a('')

    # Common client domains in ColorOS 17 that talk to our Oplus vendor HALs
    common_clients = [c for c in (
        'system_server_31_0', 'system_app_31_0', 'platform_app_31_0', 'priv_app_31_0',
        'surfaceflinger_31_0', 'audioserver_31_0', 'cameraserver_31_0',
        'oiface_31_0', 'horae_31_0', 'midasd_31_0', 'oplus_game_service_31_0',
        'oplus_phonemanager_app_31_0', 'oplus_assistantscreen_app_31_0',
        'oplus_backuprestore_app_31_0', 'opluscamera_app_31_0',
        'oplus_theias_31_0', 'oplusbootstats_31_0', 'theia_screen_monitor_31_0',
        'oplus_pmic_monitor_31_0',
        'stats', 'ostatsd', 'iopgp', 'hans', 'mmlistservice',
        'shell_31_0', 'nfc_31_0', 'bluetooth_31_0', 'radio_31_0', 'network_stack_31_0',
    ) if c in known_31]
    print(f"Verified {len(common_clients)} ColorOS client domains in 31.0")

    def add_binder_pair(client, server):
        a(f'(allow {client} {server} (binder (call transfer)))')
        a(f'(allow {server} {client} (binder (call transfer)))')
        a(f'(allow {client} {server} (fd (use)))')
        a(f'(allow {server} {client} (fd (use)))')

    # 2. Declare all 11 Oplus vendor/odm HAL domains, execs, services, init transitions, binder rules
    for dom, exe, svc, hwsvc, stem in OPLUS_DOMAINS:
        a(f'; --- {dom} ---')
        for t in (dom, exe, svc) + ((hwsvc,) if hwsvc else ()):
            if t not in known_31:
                a(f'(type {t})')
                a(f'(roletype object_r {t})')
        a(f'(typeattributeset domain ({dom}))')
        a(f'(typeattributeset halserverdomain ({dom}))')
        if 'halclientdomain' in known_31:
            a(f'(typeattributeset halclientdomain ({dom}))')
        a(f'(typeattributeset file_type ({exe}))')
        a(f'(typeattributeset vendor_file_type ({exe}))')
        a(f'(typeattributeset exec_type ({exe}))')
        if 'service_manager_type' in known_31:
            a(f'(typeattributeset service_manager_type ({svc}))')
        if 'hal_service_type' in known_31:
            a(f'(typeattributeset hal_service_type ({svc}))')
        if hwsvc and 'hwservice_manager_type' in known_31:
            a(f'(typeattributeset hwservice_manager_type ({hwsvc}))')

        # init -> domain transition
        a(f'(allow init_31_0 {exe} (file (read getattr map execute open)))')
        a(f'(allow init_31_0 {dom} (process (transition)))')
        a(f'(allow {dom} {exe} (file (read getattr map execute open entrypoint)))')
        a(f'(dontaudit init_31_0 {dom} (process (noatsecure)))')
        a(f'(allow init_31_0 {dom} (process (siginh rlimitinh)))')
        a(f'(typetransition init_31_0 {exe} process {dom})')

        # AIDL servicemanager + HIDL hwservicemanager registration
        a(f'(allow {dom} servicemanager_31_0 (binder (call transfer)))')
        a(f'(allow servicemanager_31_0 {dom} (binder (call transfer)))')
        a(f'(allow servicemanager_31_0 {dom} (dir (search)))')
        a(f'(allow servicemanager_31_0 {dom} (file (read open)))')
        a(f'(allow servicemanager_31_0 {dom} (process (getattr)))')
        a(f'(allow {dom} {svc} (service_manager (add find)))')

        if hwsvc:
            a(f'(allow {dom} hwservicemanager_31_0 (binder (call transfer)))')
            a(f'(allow hwservicemanager_31_0 {dom} (binder (call transfer)))')
            a(f'(allow hwservicemanager_31_0 {dom} (dir (search)))')
            a(f'(allow hwservicemanager_31_0 {dom} (file (read map open)))')
            a(f'(allow hwservicemanager_31_0 {dom} (process (getattr)))')
            a(f'(allow {dom} {hwsvc} (hwservice_manager (add find)))')
            if 'hidl_base_hwservice_31_0' in known_31:
                a(f'(allow {dom} hidl_base_hwservice_31_0 (hwservice_manager (add)))')
            if 'hwservicemanager_prop_31_0' in known_31:
                a(f'(allow {dom} hwservicemanager_prop_31_0 (file (read getattr map open)))')

        # Property reads common to all Oplus HALs
        a(f'(allow {dom} vendor_cos_bridge_prop (file (read getattr map open)))')
        a(f'(allow {dom} vendor_oplus_prop (file (read getattr map open)))')
        if 'vendor_default_prop_31_0' in known_31:
            a(f'(allow {dom} vendor_default_prop_31_0 (file (read getattr map open)))')

        # Client access (find + binder call/transfer + fd use)
        for cli in common_clients:
            a(f'(allow {cli} {svc} (service_manager (find)))')
            if hwsvc:
                a(f'(allow {cli} {hwsvc} (hwservice_manager (find)))')
            add_binder_pair(cli, dom)

        # Allow HAL-to-HAL calls from core Redmi HALs where needed
        for vcli in ('hal_fingerprint_default', 'hal_miface_default', 'hal_nfc_default',
                     'hal_secure_element_default', 'mtk_hal_audio', 'mtk_hal_camera',
                     'mtk_hal_sensors', 'mtk_hal_power', 'hal_displayfeature_xiaomi_default',
                     'displayfeature', 'touchfeature', 'mi_thermald'):
            if vcli in known_31:
                a(f'(allow {vcli} {svc} (service_manager (find)))')
                if hwsvc:
                    a(f'(allow {vcli} {hwsvc} (hwservice_manager (find)))')
                add_binder_pair(vcli, dom)
        a('')

    # 3. Domain-specific hardware / filesystem / proc / sysfs rules for each Oplus service
    a('; --- Specific rules: vendor_oplus_performance_shell ---')
    a('(allow init_31_0 vendor_oplus_performance_shell_exec (file (read getattr map execute open)))')
    a('(allow init_31_0 vendor_oplus_performance_shell (process (transition)))')
    a('(allow vendor_oplus_performance_shell vendor_oplus_performance_shell_exec (file (read getattr map execute open entrypoint)))')
    a('(dontaudit init_31_0 vendor_oplus_performance_shell (process (noatsecure)))')
    a('(allow init_31_0 vendor_oplus_performance_shell (process (siginh rlimitinh)))')
    a('(typetransition init_31_0 vendor_oplus_performance_shell_exec process vendor_oplus_performance_shell)')
    a('(allow vendor_oplus_performance_shell vendor_shell_exec_31_0 (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))')
    a('(allow vendor_oplus_performance_shell vendor_toolbox_exec_31_0 (file (ioctl read getattr lock map execute open watch watch_reads execute_no_trans)))')
    a('(allow vendor_oplus_performance_shell proc_meminfo_31_0 (file (ioctl read getattr lock map open watch watch_reads)))')
    a('(allow vendor_oplus_performance_shell property_socket_31_0 (sock_file (write)))')
    a('(allow vendor_oplus_performance_shell init_31_0 (unix_stream_socket (connectto)))')
    a('(allow vendor_oplus_performance_shell vendor_oplus_prop (property_service (set)))')
    a('(allow vendor_oplus_performance_shell vendor_oplus_prop (file (read getattr map open)))')
    a('')

    a('; --- Specific rules: hal_cryptoeng_oplus (App Lock AIDL Bridge) ---')
    a('(allow hal_cryptoeng_oplus vendor_data_file_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_cryptoeng_oplus cryptoeng_data_file (dir (ioctl read write create getattr setattr lock rename open add_name remove_name reparent search rmdir)))')
    a('(allow hal_cryptoeng_oplus cryptoeng_data_file (file (ioctl read write create getattr setattr lock append map unlink rename open)))')
    a('(allow vendor_init_31_0 cryptoeng_data_file (dir (create getattr setattr open read write add_name search)))')
    a('(allow init_31_0 cryptoeng_data_file (dir (create getattr setattr open read write add_name search)))')
    a('(allow hal_cryptoeng_oplus tee_device_31_0 (chr_file (ioctl read write getattr open)))')
    a('')

    a('; --- Specific rules: hal_urcc_default (CPU Vitalization URCC AIDL Bridge) ---')
    a('(allow hal_urcc_default sysfs_devices_system_cpu_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_urcc_default sysfs_devices_system_cpu_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_urcc_default sysfs_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_urcc_default sysfs_31_0 (file (ioctl read write getattr lock append map open)))')
    for st in ('sysfs_ged', 'sysfs_fpsgo', 'sysfs_fbt_cpu', 'sysfs_mtk_fpsgo', 'sysfs_mtk_core_ctl',
               'sysfs_gpu', 'sysfs_dvfsrc_devfreq', 'sysfs_dvfsrc_dbg', 'sysfs_task_turbo'):
        if st in known_31:
            a(f'(allow hal_urcc_default {st} (dir (ioctl read getattr lock open search)))')
            a(f'(allow hal_urcc_default {st} (file (ioctl read write getattr lock append map open)))')
    for pt in ('proc_ged', 'proc_perfmgr', 'proc_stat_31_0', 'proc_meminfo_31_0', 'proc_31_0'):
        if pt in known_31:
            a(f'(allow hal_urcc_default {pt} (dir (ioctl read getattr lock open search)))')
            a(f'(allow hal_urcc_default {pt} (file (ioctl read write getattr lock append map open)))')
    if 'cgroup_31_0' in known_31:
        a('(allow hal_urcc_default cgroup_31_0 (dir (ioctl read getattr lock open search)))')
        a('(allow hal_urcc_default cgroup_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_urcc_default urcc_data_file (dir (ioctl read write create getattr setattr lock rename open add_name remove_name reparent search rmdir)))')
    a('(allow hal_urcc_default urcc_data_file (file (ioctl read write create getattr setattr lock append map unlink rename open)))')
    a('(allow vendor_init_31_0 urcc_data_file (dir (create getattr setattr open read write add_name search)))')
    a('(allow init_31_0 urcc_data_file (dir (create getattr setattr open read write add_name search)))')
    a('(allow hal_urcc_default self (capability (sys_nice)))')
    a('')

    a('; --- Specific rules: hal_oplus_performance_default (PerformanceAidlProxy + stock child) ---')
    a('(allow hal_oplus_performance_default hal_oplus_performance_default_exec (file (read getattr map execute open execute_no_trans)))')
    a('(allow hal_oplus_performance_default self (binder (call transfer)))')
    a('(allow hal_oplus_performance_default self (fd (use)))')
    a('(allow hal_oplus_performance_default self (process (fork sigchld signal getsched setsched)))')
    a('(allow hal_oplus_performance_default self (capability (sys_ptrace sys_nice)))')
    for pt in ('proc_stat_31_0', 'proc_meminfo_31_0', 'proc_loadavg_31_0', 'proc_31_0',
               'proc_perfmgr', 'proc_ged', 'oplus_performance_proc'):
        if pt in known_31 or pt == 'oplus_performance_proc':
            a(f'(allow hal_oplus_performance_default {pt} (dir (ioctl read getattr lock open search)))')
            a(f'(allow hal_oplus_performance_default {pt} (file (ioctl read getattr lock map open)))')
    a('(allow hal_oplus_performance_default sysfs_devices_system_cpu_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_oplus_performance_default sysfs_devices_system_cpu_31_0 (file (ioctl read getattr lock map open)))')
    a('(allow hal_oplus_performance_default sysfs_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_oplus_performance_default sysfs_31_0 (file (ioctl read getattr lock map open)))')
    a('(allow hal_oplus_performance_default domain (dir (search)))')
    a('(allow hal_oplus_performance_default domain (file (read getattr open)))')
    a('')

    a('; --- Specific rules: hal_oplus_touch_aidl_default (OplusTouchAidlBridge v4) ---')
    a('(allow hal_oplus_touch_aidl_default touchfeature_device (chr_file (ioctl read write getattr lock append map open)))')
    a('(allow hal_oplus_touch_aidl_default input_device_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_oplus_touch_aidl_default input_device_31_0 (chr_file (ioctl read write getattr lock open)))')
    a('(allow hal_oplus_touch_aidl_default uhid_device_31_0 (chr_file (ioctl read write getattr open)))')
    a('(allow hal_oplus_touch_aidl_default sysfs_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_oplus_touch_aidl_default sysfs_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_oplus_touch_aidl_default proc_31_0 (dir (search)))')
    a('(allow hal_oplus_touch_aidl_default proc_31_0 (file (read getattr open)))')
    a('')

    a('; --- Specific rules: oplus_hal_displaypanelfeature (incl. xia.display.adaptor) ---')
    a('(allow oplus_hal_displaypanelfeature self (capability (sys_ptrace dac_override)))')
    a('(allow oplus_hal_displaypanelfeature domain (dir (search open read)))')
    a('(allow oplus_hal_displaypanelfeature domain (file (getattr open read)))')
    a('(allow oplus_hal_displaypanelfeature system_server_31_0 (process (ptrace)))')
    a('(allow system_server_31_0 oplus_hal_displaypanelfeature (process (signal)))')
    a('(allow oplus_hal_displaypanelfeature system_data_root_file_31_0 (dir (add_name create setattr write search open read getattr)))')
    a('(allow oplus_hal_displaypanelfeature system_data_root_file_31_0 (file (create open write read getattr setattr)))')
    a('(allow oplus_hal_displaypanelfeature system_file_31_0 (file (getattr open read)))')
    a('(allow oplus_hal_displaypanelfeature zygote_exec_31_0 (file (getattr open read)))')
    a('(allow oplus_hal_displaypanelfeature system_prop_31_0 (file (getattr map open read)))')
    a('(allow oplus_hal_displaypanelfeature vndbinder_device_31_0 (chr_file (ioctl map open read write)))')
    a('(allow oplus_hal_displaypanelfeature vndservicemanager_31_0 (binder (call transfer)))')
    a('(allow oplus_hal_displaypanelfeature sysfs_leds_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow oplus_hal_displaypanelfeature sysfs_leds_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow oplus_hal_displaypanelfeature sysfs_leds_31_0 (lnk_file (read getattr)))')
    for st in ('sys_lcd_brightness_file', 'vendor_sysfs_displayfeature', 'sysfs_31_0'):
        if st in known_31:
            a(f'(allow oplus_hal_displaypanelfeature {st} (dir (ioctl read getattr lock open search)))')
            a(f'(allow oplus_hal_displaypanelfeature {st} (file (ioctl read write getattr lock append map open)))')
            a(f'(allow oplus_hal_displaypanelfeature {st} (lnk_file (read getattr)))')
    a('(allow oplus_hal_displaypanelfeature vendor_displayfeature_device (chr_file (ioctl read write getattr open)))')
    a('(allow oplus_hal_displaypanelfeature hal_displayfeature_xiaomi_hwservice (hwservice_manager (find)))')
    add_binder_pair('oplus_hal_displaypanelfeature', 'hal_displayfeature_xiaomi_default')
    if 'surfaceflinger_service_31_0' in known_31:
        a('(allow oplus_hal_displaypanelfeature surfaceflinger_service_31_0 (service_manager (find)))')
    a('(allow oplus_hal_displaypanelfeature oplus_addon_data_file (dir (ioctl read write create getattr setattr lock open add_name remove_name search)))')
    a('(allow oplus_hal_displaypanelfeature oplus_addon_data_file (file (ioctl read write create getattr setattr lock append map unlink open)))')
    a('(allow oplus_hal_displaypanelfeature vendor_data_file_31_0 (dir (ioctl read getattr open search)))')
    a('')

    a('; --- Specific rules: hal_charger_oplus / oplus_orms_aidl_service / powermonitor / project / nfc ---')
    a('(allow hal_charger_oplus self (netlink_kobject_uevent_socket (bind create getopt read setopt)))')
    a('(allow hal_charger_oplus block_device_31_0 (dir (search)))')
    for st in ('sysfs_battery_supply', 'sysfs_power_supply', 'sysfs_usb_supply', 'sysfs_bms_device',
               'sysfs_usbpd_device', 'sysfs_batteryinfo_31_0', 'sysfs_31_0', 'sysfs_thermal_31_0', 'sysfs_therm'):
        if st in known_31:
            a(f'(allow hal_charger_oplus {st} (dir (ioctl read getattr lock open search)))')
            a(f'(allow hal_charger_oplus {st} (file (ioctl read write getattr lock append map open)))')
            a(f'(allow hal_charger_oplus {st} (lnk_file (read getattr)))')
    a('(allow hal_oplus_performance_default proc_version_31_0 (file (getattr open read)))')
    a('(allow oplus_orms_aidl_service proc_version_31_0 (file (getattr open read)))')
    for st in ('sysfs_devices_system_cpu_31_0', 'sysfs_31_0', 'cgroup_31_0', 'proc_perfmgr', 'proc_ged', 'proc_31_0'):
        if st in known_31:
            a(f'(allow oplus_orms_aidl_service {st} (dir (ioctl read getattr lock open search)))')
            a(f'(allow oplus_orms_aidl_service {st} (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_oplus_powermonitor_default self (capability (sys_ptrace)))')
    a('(allow hal_oplus_powermonitor_default proc_stat_31_0 (file (read getattr open)))')
    a('(allow hal_oplus_powermonitor_default proc_meminfo_31_0 (file (read getattr open)))')
    a('(allow hal_oplus_powermonitor_default sysfs_31_0 (dir (read getattr open search)))')
    a('(allow hal_oplus_powermonitor_default sysfs_31_0 (file (read getattr open)))')
    a('(allow hal_oplus_powermonitor_default domain (dir (search)))')
    a('(allow hal_oplus_powermonitor_default domain (file (read getattr open)))')
    a('(allow hal_project_oplus_aidl oplus_project_proc (dir (read getattr open search)))')
    a('(allow hal_project_oplus_aidl oplus_project_proc (file (read getattr open)))')
    a('(allow hal_project_oplus_aidl proc_31_0 (file (read getattr open)))')
    a('(allow hal_project_oplus_aidl sysfs_31_0 (file (read getattr open)))')
    if 'nfc_device_31_0' in known_31:
        a('(allow hal_oplus_nfc_default nfc_device_31_0 (chr_file (ioctl read write getattr open)))')
        a('(allow hal_nfcextns_default nfc_device_31_0 (chr_file (ioctl read write getattr open)))')
    a('')

    # 4. Surgical additions for our 5 AOSP AIDL Bridges on native Redmi 31.0 domains
    a('; ============================================================================')
    a('; Surgical Enforcing Rules for 5 AOSP AIDL Bridges (Redmi 31.0 native domains)')
    a('; ============================================================================')

    a('; 1) VibratorAidlBridge (hal_vibrator_default)')
    a('(allow hal_vibrator_default sysfs_leds_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_vibrator_default sysfs_leds_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_vibrator_default sysfs_leds_31_0 (lnk_file (read getattr)))')
    a('(allow hal_vibrator_default vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow hal_vibrator_default vendor_oplus_prop (file (read getattr map open)))')
    for cli in ('system_server_31_0', 'system_app_31_0', 'platform_app_31_0', 'oiface_31_0', 'oplus_game_service_31_0'):
        if cli in known_31:
            add_binder_pair(cli, 'hal_vibrator_default')
    a('')

    a('; 2) IrAidlBridge (hal_ir_default)')
    a('(allow hal_ir_default vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow hal_ir_default servicemanager_31_0 (binder (call transfer)))')
    a('(allow servicemanager_31_0 hal_ir_default (binder (call transfer)))')
    a('(allow servicemanager_31_0 hal_ir_default (dir (search)))')
    a('(allow servicemanager_31_0 hal_ir_default (file (read open)))')
    a('(allow servicemanager_31_0 hal_ir_default (process (getattr)))')
    a('')

    a('; 3) FodAidlBridge v5 (hal_fingerprint_default)')
    a('(allow hal_fingerprint_default touchfeature_device (chr_file (ioctl read write getattr lock append map open)))')
    a('(allow hal_fingerprint_default input_device_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_fingerprint_default input_device_31_0 (chr_file (ioctl read getattr lock open)))')
    a('(allow hal_fingerprint_default vendor_displayfeature_device (chr_file (ioctl read write getattr lock append map open)))')
    a('(allow hal_fingerprint_default vendor_sysfs_displayfeature (dir (ioctl read getattr lock open search)))')
    a('(allow hal_fingerprint_default vendor_sysfs_displayfeature (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_fingerprint_default sysfs_31_0 (dir (ioctl read getattr lock open search)))')
    a('(allow hal_fingerprint_default sysfs_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow hal_fingerprint_default hal_displayfeature_xiaomi_hwservice (hwservice_manager (find)))')
    add_binder_pair('hal_fingerprint_default', 'hal_displayfeature_xiaomi_default')
    a('(allow hal_fingerprint_default vendor_fingerprint_data_file (dir (ioctl read write create getattr setattr lock rename open add_name remove_name reparent search rmdir)))')
    a('(allow hal_fingerprint_default vendor_fingerprint_data_file (file (ioctl read write create getattr setattr lock append map unlink rename open)))')
    a('(allow hal_fingerprint_default vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow hal_fingerprint_default vendor_oplus_prop (file (read getattr map open)))')
    a('(allow hal_fingerprint_default servicemanager_31_0 (binder (call transfer)))')
    a('(allow servicemanager_31_0 hal_fingerprint_default (binder (call transfer)))')
    a('(allow servicemanager_31_0 hal_fingerprint_default (dir (search)))')
    a('(allow servicemanager_31_0 hal_fingerprint_default (file (read open)))')
    a('(allow servicemanager_31_0 hal_fingerprint_default (process (getattr)))')
    for cli in ('system_server_31_0', 'platform_app_31_0', 'system_app_31_0', 'priv_app_31_0'):
        if cli in known_31:
            add_binder_pair(cli, 'hal_fingerprint_default')
    a('')

    a('; 4) FaceAidlBridge v6 (runs in native Xiaomi hal_miface_default, already hal_face_server!)')
    a('(allow cameraserver_31_0 hal_miface_default (binder (call transfer)))')
    a('(allow hal_miface_default cameraserver_31_0 (binder (call transfer)))')
    a('(allow hal_miface_default vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow hal_miface_default vendor_oplus_prop (file (read getattr map open)))')
    for cli in ('system_server_31_0', 'platform_app_31_0', 'system_app_31_0', 'priv_app_31_0'):
        if cli in known_31:
            add_binder_pair(cli, 'hal_miface_default')
    # Also keep hal_face_default clean just in case
    a('(allow cameraserver_31_0 hal_face_default (binder (call transfer)))')
    a('(allow hal_face_default cameraserver_31_0 (binder (call transfer)))')
    a('(allow hal_face_default cameraserver_31_0 (fd (use)))')
    a('(allow hal_face_default hal_graphics_allocator_default (fd (use)))')
    a('(allow hal_face_default vendor_cos_bridge_prop (file (read getattr map open)))')
    a('')

    a('; 5) SensorsAidlBridge v3 (mtk_hal_sensors)')
    a('(allow mtk_hal_sensors self (capability2 (block_suspend)))')
    a('(allow mtk_hal_sensors sysfs_wake_lock_31_0 (file (ioctl read write getattr lock append map open)))')
    a('(allow mtk_hal_sensors servicemanager_31_0 (binder (call transfer)))')
    a('(allow servicemanager_31_0 mtk_hal_sensors (binder (call transfer)))')
    a('(allow servicemanager_31_0 mtk_hal_sensors (dir (search)))')
    a('(allow servicemanager_31_0 mtk_hal_sensors (file (read open)))')
    a('(allow servicemanager_31_0 mtk_hal_sensors (process (getattr)))')
    a('(allow mtk_hal_sensors vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow mtk_hal_sensors vendor_oplus_prop (file (read getattr map open)))')
    a('')

    # 5. ColorOS system_ext <-> Redmi vendor compatibility + Debug property toggle
    a('; ============================================================================')
    a('; ColorOS 17 system_ext <-> Redmi vendor compatibility & Debug Prop Toggle')
    a('; ============================================================================')
    # Debug prop (persist.vendor.cos.bridge.debug) & vendor_oplus_prop read/write
    a('(allow domain vendor_cos_bridge_prop (file (read getattr map open)))')
    a('(allow domain vendor_oplus_prop (file (read getattr map open)))')
    for setter in ('init_31_0', 'vendor_init_31_0', 'shell_31_0'):
        if setter in known_31:
            a(f'(allow {setter} property_socket_31_0 (sock_file (write)))')
            a(f'(allow {setter} init_31_0 (unix_stream_socket (connectto)))')
            a(f'(allow {setter} vendor_cos_bridge_prop (property_service (set)))')
            if setter != 'shell_31_0':
                a(f'(allow {setter} vendor_oplus_prop (property_service (set)))')
    # ColorOS OnScreenFingerprint (platform_app) -> Xiaomi displayfeature & light HAL
    a('(allow platform_app_31_0 hal_displayfeature_xiaomi_hwservice (hwservice_manager (find)))')
    add_binder_pair('platform_app_31_0', 'hal_displayfeature_xiaomi_default')
    a('(allow platform_app_31_0 mtk_hal_light (binder (call transfer)))')
    a('(allow system_app_31_0 hal_displayfeature_xiaomi_hwservice (hwservice_manager (find)))')
    add_binder_pair('system_app_31_0', 'hal_displayfeature_xiaomi_default')
    # ColorOS horae/midasd/stats/oiface -> Redmi thermal/power/allocator HALs
    for c in ('horae_31_0', 'midasd_31_0', 'oiface_31_0', 'stats', 'ostatsd'):
        if c in known_31:
            a(f'(allow {c} hal_allocator_default (binder (call transfer)))')
            a(f'(allow {c} mtk_hal_power (binder (call transfer)))')
            a(f'(allow {c} hal_thermal_default (binder (call transfer)))')
            a(f'(allow {c} mi_thermald (binder (call transfer)))')
    # Fix observed boot12 AVCs
    if 'audioserver_31_0' in known_31 and 'statsd_31_0' in known_31:
        a('(allow audioserver_31_0 statsd_31_0 (unix_dgram_socket (sendto)))')
    if 'mmlistservice' in known_31 and 'mediaprovider_app' in known_31:
        a('(allow mmlistservice mediaprovider_app (dir (search)))')
        a('(allow mmlistservice mediaprovider_app (file (read getattr open)))')
    # vendor_init / init chmod/chown on our device nodes & data dirs
    for d in ('touchfeature_device', 'vendor_displayfeature_device', 'fingerprint_device'):
        a(f'(allow vendor_init_31_0 {d} (chr_file (getattr setattr)))')
        a(f'(allow init_31_0 {d} (chr_file (getattr setattr)))')
    a('(allow vendor_init_31_0 vendor_fingerprint_data_file (dir (create getattr setattr open read write add_name search)))')
    a('(allow init_31_0 vendor_fingerprint_data_file (dir (create getattr setattr open read write add_name search)))')

    # --- Boot14 audited Enforcing fixes (all boot-time + runtime AVCs resolved) ---
    a('; --- Boot14 audited Enforcing rules (kernel, init, vendor_init, system_server, HALs) ---')
    # 1. kernel kdevtmpfs device node creation (dm-*, nxp-nci, etc.)
    a('(allow kernel_31_0 device_31_0 (dir (add_name write)))')
    a('(allow kernel_31_0 device_31_0 (blk_file (create setattr)))')
    a('(allow kernel_31_0 device_31_0 (chr_file (create setattr)))')
    # 2. init boot mounts, sockets, proc/sysfs writes
    a('(allow init_31_0 vendor_configs_file_31_0 (file (mounton)))')
    a('(allow init_31_0 system_file_31_0 (file (mounton)))')
    if 'debug_data_file' in known_31:
        a('(allow init_31_0 debug_data_file (dir (mounton)))')
        a('(allow audioserver_31_0 debug_data_file (dir (getattr open read search)))')
    a('(allow init_31_0 socket_device_31_0 (sock_file (create setattr unlink)))')
    if 'proc_bootprof' in known_31:
        a('(allow init_31_0 proc_bootprof (file (open write)))')
    a('(allow init_31_0 sysfs_31_0 (file (open write)))')
    if 'sysfs_devices_block_31_0' in known_31:
        a('(allow init_31_0 sysfs_devices_block_31_0 (file (open write)))')
    if 'sysfs_fs_f2fs_31_0' in known_31:
        a('(allow init_31_0 sysfs_fs_f2fs_31_0 (file (setattr)))')
    a('(allow init_31_0 loop_device_31_0 (blk_file (ioctl)))')
    # 3. system_server backlight, battery, extcon, vendor_default_prop
    a('(allow system_server_31_0 sysfs_leds_31_0 (file (getattr open read write)))')
    a('(allow system_server_31_0 sysfs_battery_supply (file (getattr open read)))')
    a('(allow system_server_31_0 sysfs_31_0 (file (getattr open read)))')
    # 4. generate_runtime_prop (getprop)
    if 'generate_runtime_prop' in known_31:
        a('(allow generate_runtime_prop property_type (file (getattr map open read)))')
    # 5. Property reads for core & vendor daemons under ColorOS 17 + Redmi 31.0
    for d in ('zygote_31_0', 'system_server_31_0', 'surfaceflinger_31_0', 'audioserver_31_0',
              'bootanim_31_0', 'vtservice_31_0', 'netdiag_31_0', 'crash_dump_31_0'):
        if d in known_31:
            a(f'(allow {d} vendor_default_prop_31_0 (file (getattr map open read)))')
    if 'oplus_fingerprint_prop_31_0' in known_31:
        a('(allow zygote_31_0 oplus_fingerprint_prop_31_0 (file (getattr map open read)))')
    for d in ('displayfeature', 'hal_displayfeature_xiaomi_default', 'mediacodec', 'mtk_hal_camera'):
        if d in known_31:
            a(f'(allow {d} default_prop_31_0 (file (getattr map open read)))')
    if 'system_video_framework_debug_log_prop' in known_31:
        a('(allow hal_miface_default system_video_framework_debug_log_prop (file (getattr map open read)))')
        a('(allow mtk_hal_camera system_video_framework_debug_log_prop (file (getattr map open read)))')
    if 'audio_tunning_prop' in known_31:
        a('(allow mtk_hal_audio audio_tunning_prop (file (getattr map open read)))')
        a('(allow audioserver_31_0 audio_tunning_prop (property_service (set)))')
    if 'audio_vendor_parameter_parser' in known_31 and 'system_audio_config_prop' in known_31:
        a('(allow audio_vendor_parameter_parser system_audio_config_prop (file (getattr map open read)))')
    # 6. vendor_init boot properties & directories
    a('(allow vendor_init_31_0 vendor_userdir_file (dir (add_name write)))')
    a('(allow vendor_init_31_0 proc_dirty_31_0 (file (write)))')
    a('(allow vendor_init_31_0 device_31_0 (chr_file (getattr)))')
    for vp in ('oplus_fingerprint_prop_31_0', 'vendor_mtk_atm_mdmode_prop', 'vendor_mtkcam_prop',
               'system_mtk_telecom_vibrate_prop', 'system_oplus_radio_prop', 'config_prop_31_0',
               'exported_system_prop_31_0', 'bluetooth_prop_31_0',
               'build_prop_31_0', 'default_prop_31_0', 'nfc_prop_31_0', 'radio_prop_31_0'):
        if vp in known_31:
            a(f'(allow vendor_init_31_0 {vp} (property_service (set)))')
    # 7. Remaining MTK/Xiaomi/ColorOS daemon rules from boot14
    a('(allow hal_health_default sysfs_31_0 (file (getattr open read)))')
    a('(allow mtk_hal_power thermal_data_file (dir (read watch)))')
    a('(allow mtk_hal_power vendor_mtk_powerhal_gpu_prop (property_service (set)))')
    a('(allow boardid_bin vendor_default_prop_31_0 (property_service (set)))')
    a('(allow connsyslogger_31_0 vendor_default_prop_31_0 (property_service (set)))')
    a('(allow rild vendor_default_prop_31_0 (property_service (set)))')
    a('(allow hal_fingerprint_default vendor_default_prop_31_0 (property_service (set)))')
    a('(allow vendor_hal_citsensorservice_xiaomi_default vendor_default_prop_31_0 (property_service (set)))')
    a('(allow vendor_hal_citsensorservice_xiaomi_default dmabuf_system_heap_device_31_0 (chr_file (open read)))')
    a('(allow vendor_hal_citsensorservice_xiaomi_default dmabuf_system_secure_heap_device_31_0 (chr_file (open read)))')
    a('(allow vendor_touch_init_shell vendor_panel_color_prop (property_service (set)))')
    for d in ('ccci_mdinit', 'fuelgauged_nvram', 'initprop_bin', 'nvram_daemon', 'kcmdlinectrl', 'misctrl'):
        if d in known_31:
            a(f'(allow {d} proc_bootconfig_31_0 (file (getattr open read)))')
            a(f'(allow {d} proc_cmdline_31_0 (file (getattr open read)))')
            a(f'(allow {d} sysfs_dt_firmware_android_31_0 (dir (search)))')
            a(f'(allow {d} sysfs_dt_firmware_android_31_0 (file (getattr open read)))')
    a('(allow initprop_bin self (capability (dac_read_search)))')
    a('(allow initprop_bin radio_control_prop_31_0 (file (getattr map open read)))')
    if 'criticallog' in known_31:
        a('(allow criticallog hal_project_aidl_service (service_manager (find)))')
        add_binder_pair('criticallog', 'hal_project_oplus_aidl')
        if 'mnt_vendor_file_31_0' in known_31:
            a('(allow criticallog mnt_vendor_file_31_0 (dir (search)))')
    if 'game_service' in known_31:
        a('(allow bootanim_31_0 game_service (service_manager (find)))')
    if 'oplusoiface_service' in known_31:
        a('(allow bootanim_31_0 oplusoiface_service (service_manager (find)))')
    a('(allow panelcolor_bin proc_tp (file (open read)))')
    a('(allow bip net_dns_prop_31_0 (file (getattr map open read)))')
    a('(allow init_insmod_sh self (capability (sys_nice)))')
    a('(allow init_insmod_sh kernel_31_0 (process (setsched)))')
    if 'oplus_dump_netcfg_31_0' in known_31:
        a('(allow oplus_dump_netcfg_31_0 netd_service_31_0 (service_manager (find)))')
        a('(allow oplus_dump_netcfg_31_0 netd_31_0 (binder (call)))')
        a('(allow netd_31_0 oplus_dump_netcfg_31_0 (fd (use)))')
        a('(allow netd_31_0 oplus_dump_netcfg_31_0 (fifo_file (write)))')
    a('(allow fsck_31_0 rescue_block_device (blk_file (ioctl open read write)))')
    a('(allow ueventd_31_0 miupdate_block_device (blk_file (getattr setattr)))')
    if 'persist_data_file' in known_31:
        a('(allow vold_31_0 persist_data_file (dir (ioctl open read)))')
    if 'proc_gpu_memory' in known_31:
        a('(allow surfaceflinger_31_0 proc_gpu_memory (file (getattr open read)))')
    if 'bspFwUpdate' in known_31:
        a('(allow bspFwUpdate vendor_file_31_0 (dir (open read)))')
        a('(allow bspFwUpdate system_data_file_31_0 (dir (add_name create open watch write)))')
    a('(allow cameraserver_31_0 vendor_file_31_0 (file (getattr map open read)))')
    a('(allow aee_aedv self (capability (dac_override)))')
    # 8. oplus_hal_engineer_default (vendor.oplus.hardware.engineer.aidl.apex) + last 3 boot15 items
    a('(allow oplus_hal_engineer_default proc_31_0 (dir (search)))')
    a('(allow oplus_hal_engineer_default proc_31_0 (file (getattr open read)))')
    a('(allow oplus_hal_engineer_default sysfs_31_0 (dir (getattr open read search)))')
    a('(allow oplus_hal_engineer_default sysfs_31_0 (file (getattr open read write)))')
    a('(allow oplus_hal_engineer_default oplus_project_proc (dir (getattr open read search)))')
    a('(allow oplus_hal_engineer_default oplus_project_proc (file (getattr open read)))')
    a('(allow oplus_hal_engineer_default vendor_data_file_31_0 (dir (getattr open read write add_name search)))')
    a('(allow oplus_hal_engineer_default vendor_data_file_31_0 (file (getattr open read write create)))')
    a('(allow oplus_hal_engineer_default property_socket_31_0 (sock_file (write)))')
    a('(allow oplus_hal_engineer_default init_31_0 (unix_stream_socket (connectto)))')
    a('(allow oplus_hal_engineer_default vendor_oplus_prop (property_service (set)))')
    if 'mtk_hal_nvramagent' in known_31:
        add_binder_pair('oplus_hal_engineer_default', 'mtk_hal_nvramagent')
    if 'proc_bootprof' in known_31:
        a('(allow init_31_0 proc_bootprof (file (setattr)))')
    a('(allow ueventd_31_0 miupdate_block_device (blk_file (create)))')
    a('(allow vendor_init_31_0 system_file_31_0 (file (getattr open read)))')
    if 'vts_status_prop' in known_31:
        a('(allow vendor_init_31_0 vts_status_prop (file (getattr map open read)))')

    # 9. Boot17 AI Service (AIUnit / AON / AIBoost / NNAPI / Thermal) + Boot16 Runtime AVCs
    a('; --- Boot17 AI Service (AIUnit / AON / NNAPI / Thermal) & Boot16 Runtime AVCs ---')
    # AIUnit / AONService / system apps -> thermal sysfs, cgroup search, NNAPI HAL (mtk-gpu_shim / mtk-neuron_shim)
    for appdom in ('priv_app_31_0', 'priv_app_36', 'platform_app_31_0', 'platform_app_36', 'system_app_31_0'):
        if appdom in known_31:
            a(f'(allow {appdom} sysfs_31_0 (dir (getattr open read search)))')
            a(f'(allow {appdom} sysfs_therm (dir (getattr open read search)))')
            a(f'(allow {appdom} sysfs_therm (file (getattr open read)))')
            a(f'(allow {appdom} cgroup_31_0 (dir (search)))')
            if 'cgroup_v2_31_0' in known_31:
                a(f'(allow {appdom} cgroup_v2_31_0 (dir (search)))')
            if 'hal_neuralnetworks_service' in known_31 and 'mtk_hal_neuralnetworks' in known_31:
                a(f'(allow {appdom} hal_neuralnetworks_service (service_manager (find)))')
                add_binder_pair(appdom, 'mtk_hal_neuralnetworks')
    if 'untrusted_app_31_0' in known_31 and 'hal_neuralnetworks_service' in known_31 and 'mtk_hal_neuralnetworks' in known_31:
        a('(allow untrusted_app_31_0 hal_neuralnetworks_service (service_manager (find)))')
        add_binder_pair('untrusted_app_31_0', 'mtk_hal_neuralnetworks')

    # gatekeeperd -> hal_cryptoeng_oplus
    a('(allow gatekeeperd_31_0 hal_cryptoeng_service (service_manager (find)))')
    add_binder_pair('gatekeeperd_31_0', 'hal_cryptoeng_oplus')
    # mediaserver -> hal_oplus_performance_default & props
    a('(allow mediaserver_31_0 hal_oplus_performance_service (service_manager (find)))')
    add_binder_pair('mediaserver_31_0', 'hal_oplus_performance_default')
    a('(allow mediaserver_31_0 vendor_default_prop_31_0 (file (getattr map open read)))')
    if 'vendor_mtk_debug_sf_duration_prop' in known_31:
        a('(allow mediaserver_31_0 vendor_mtk_debug_sf_duration_prop (file (getattr map open read)))')
    # hal_miface_default props
    a('(allow hal_miface_default default_prop_31_0 (file (getattr map open read)))')
    if 'vendor_fp_prop' in known_31:
        a('(allow hal_miface_default vendor_fp_prop (file (getattr map open read)))')
    # hal_oplus_performance_default -> sysfs_fs_f2fs & sysfs_zram (read + writeback control for RAM Expansion AIDL bridge)
    for st in ('sysfs_fs_f2fs_31_0', 'sysfs_zram_31_0'):
        if st in known_31:
            a(f'(allow hal_oplus_performance_default {st} (dir (getattr open read search)))')
            a(f'(allow hal_oplus_performance_default {st} (file (getattr open read write setattr)))')
    # horae / midasd -> thermal, battery, usb, chipid sysfs
    for d in ('horae_31_0', 'midasd_31_0'):
        if d in known_31:
            a(f'(allow {d} sysfs_31_0 (dir (getattr open read search)))')
            for st in ('sysfs_therm', 'sysfs_usb_supply', 'sysfs_battery_supply', 'sysfs_chipid'):
                if st in known_31:
                    a(f'(allow {d} {st} (dir (getattr open read search)))')
                    a(f'(allow {d} {st} (file (getattr open read)))')
    # oiface -> sysfs_ged
    if 'oiface_31_0' in known_31 and 'sysfs_ged' in known_31:
        a('(allow oiface_31_0 sysfs_ged (dir (getattr open read search)))')
        a('(allow oiface_31_0 sysfs_ged (file (getattr open read)))')
    # stats -> power/battery/usb/wakeup/trusty sysfs
    if 'stats' in known_31:
        a('(allow stats sysfs_31_0 (file (getattr open read)))')
        for st in ('sysfs_batteryinfo_31_0', 'sysfs_battery_supply', 'sysfs_usb_supply',
                   'sysfs_wakeup_31_0', 'sys_usb_rawbulk', 'mtee_trusty_file'):
            if st in known_31:
                a(f'(allow stats {st} (dir (getattr open read search)))')
                a(f'(allow stats {st} (file (getattr open read)))')
    # system_suspend -> sysfs battery/usb/generic read
    if 'system_suspend' in known_31:
        a('(allow system_suspend sysfs_31_0 (file (getattr open read)))')
        for st in ('sysfs_batteryinfo_31_0', 'sysfs_usb_supply'):
            if st in known_31:
                a(f'(allow system_suspend {st} (file (getattr open read)))')
    # mtk_hal_power -> cpu0maxfreq & therm write
    for st in ('sysfs_cpu0maxfreq', 'sysfs_therm'):
        if st in known_31:
            a(f'(allow mtk_hal_power {st} (file (getattr open read write)))')
    # mtk_hal_audio, rild, mnld -> default_prop / system_prop read
    for d in ('mtk_hal_audio', 'rild', 'mnld'):
        if d in known_31:
            a(f'(allow {d} default_prop_31_0 (file (getattr map open read)))')
    if 'mnld' in known_31:
        a('(allow mnld system_prop_31_0 (file (getattr map open read)))')
    # system_app -> cpu0maxfreq, leds, storage_config_prop, debug_data_file map
    for st in ('sysfs_cpu0maxfreq', 'sysfs_leds_31_0'):
        if st in known_31:
            a(f'(allow system_app_31_0 {st} (file (getattr open read)))')
    if 'storage_config_prop_31_0' in known_31:
        a('(allow system_app_31_0 storage_config_prop_31_0 (file (getattr map open read)))')
    if 'debug_data_file' in known_31:
        a('(allow system_app_31_0 debug_data_file (file (getattr map open read)))')
    # platform_app / platform_app_36 / device_as_webcam / bluetooth / kernel / installd / engineer / insmod / mmlist / stp_dump3
    if 'ota_package_file_31_0' in known_31:
        a('(allow platform_app_31_0 ota_package_file_31_0 (dir (getattr open read search)))')
    a('(allow platform_app_31_0 self (netlink_generic_socket (bind create getattr read setopt write)))')
    if 'platform_app_36' in known_31 and 'opluscustomize_service' in known_31:
        a('(allow platform_app_36 opluscustomize_service (service_manager (find)))')
    if 'device_as_webcam' in known_31 and 'osense_service' in known_31:
        a('(allow device_as_webcam osense_service (service_manager (find)))')
    a('(allow bluetooth_31_0 self (netlink_generic_socket (bind create getattr read setopt write)))')
    a('(allow kernel_31_0 device_31_0 (chr_file (getattr unlink)))')
    a('(allow kernel_31_0 device_31_0 (dir (remove_name rmdir)))')
    if 'installd_31_0' in known_31:
        for ft in ('apex_art_data_file', 'apex_info_file_31_0'):
            if ft in known_31:
                a(f'(allow installd_31_0 {ft} (dir (getattr open read search)))')
                a(f'(allow installd_31_0 {ft} (file (getattr map open read)))')
        for pt in ('build_attestation_prop', 'oplus_dex_prop', 'oplus_translator_prop', 'system_mtk_app32_boost_prop'):
            if pt in known_31:
                a(f'(allow installd_31_0 {pt} (file (getattr map open read)))')
        if 'statsd_31_0' in known_31:
            a('(allow installd_31_0 statsd_31_0 (unix_dgram_socket (sendto)))')
        if 'statsdw_socket_31_0' in known_31:
            a('(allow installd_31_0 statsdw_socket_31_0 (sock_file (write)))')
        a('(allow installd_31_0 tmpfs_31_0 (file (execute map read write)))')
    a('(allow oplus_hal_engineer_default block_device_31_0 (dir (search)))')
    a('(allow oplus_hal_engineer_default mnt_vendor_file_31_0 (dir (search)))')
    if 'init_insmod_sh' in known_31:
        a('(allow init_insmod_sh proc_cmdline_31_0 (file (getattr open read)))')
    if 'mmlistservice' in known_31:
        a('(allow mmlistservice radio_31_0 (dir (search)))')
        a('(allow mmlistservice radio_31_0 (file (getattr open read)))')
    if 'stp_dump3' in known_31:
        a('(allow stp_dump3 vendor_data_file_31_0 (dir (write remove_name)))')

    # 10. Boot18 Enforcing Polish: oplus_dnsproxyd_socket + remaining minor runtime AVCs
    a('; --- Boot18 Enforcing Polish (oplus_dnsproxyd_socket + final minor runtime AVCs) ---')
    a('(allow netdomain oplus_dnsproxyd_socket (sock_file (write)))')
    a('(allow init_31_0 oplus_dnsproxyd_socket (sock_file (create getattr setattr unlink write)))')
    a('(allow netd_31_0 oplus_dnsproxyd_socket (sock_file (create getattr setattr unlink write)))')
    a('(allow ostatsd sysfs_chipid (file (getattr open read)))')
    a('(allow oiface_31_0 sysfs_chipid (file (getattr open read)))')
    a('(allow oiface_31_0 sysfs_cpu0maxfreq (file (getattr open read)))')
    a('(allow system_server_31_0 wifi_hal_prop_31_0 (file (getattr map open read)))')
    a('(allow system_server_31_0 binderfs_logs_transactions (file (getattr open read)))')
    a('(allow hal_wifi_default persist_vendor_debug_wifi_prop_31_0 (file (getattr map open read)))')
    a('(allow oplus_hal_engineer_default boot_status_prop_31_0 (file (getattr map open read)))')
    a('(allow oplus_hal_engineer_default persist_data_file (dir (search)))')
    a('(allow mtk_hal_c2 system_prop_31_0 (file (getattr map open read)))')
    for d in ('platform_app_31_0', 'priv_app_31_0', 'priv_app_36', 'radio_31_0'):
        if d in known_31:
            a(f'(allow {d} bluetooth_prop_31_0 (file (getattr map open read)))')
            a(f'(allow {d} bluetooth_lea_prop (file (getattr map open read)))')
    for d in ('untrusted_app_31_0', 'untrusted_app_32'):
        if d in known_31:
            a(f'(allow {d} theme_prop_31_0 (file (getattr map open read)))')
    a('(allow system_suspend sysfs_battery_supply (file (getattr open read)))')
    a('(allow kernel_31_0 device_31_0 (blk_file (getattr unlink)))')
    a('(allow network_stack_31_0 osense_service (service_manager (find)))')
    a('(allow secure_element_31_0 osense_service (service_manager (find)))')
    a('(allow secure_element_31_0 secure_element_vendor_data_file (dir (search)))')
    a('(allow hal_oplus_performance_default sysfs_31_0 (file (write)))')
    a('(allow midasd_31_0 mnt_user_file_31_0 (dir (getattr open read search)))')
    a('(allow midasd_31_0 mnt_user_file_31_0 (file (getattr open read)))')
    a('(allow nandswap self (capability (dac_read_search)))')
    for ft in ('mnt_user_file_31_0', 'mnt_vendor_file_31_0', 'mnt_pass_through_file_31_0',
               'metadata_file_31_0', 'linkerconfig_file_31_0', 'shell_data_file_31_0', 'media_userdir_file'):
        a(f'(allow nandswap {ft} (dir (getattr search)))')
    a('(allow nandswap dm_device_31_0 (blk_file (getattr)))')
    a('(allow oplusbootstats_31_0 block_device_31_0 (dir (search)))')
    a('(allow bpfloader proc_meminfo_31_0 (file (getattr open read)))')
    a('(allow vendor_oplus_performance_shell debug_prop_31_0 (property_service (set)))')
    a('(allow surfaceflinger_31_0 property_socket_31_0 (sock_file (write)))')
    a('(allow surfaceflinger_31_0 init_31_0 (unix_stream_socket (connectto)))')
    a('(allow surfaceflinger_31_0 vendor_oplus_prop (property_service (set)))')
    a('')

    # 11. Boot19 SIM Signal Bar (IRadioStable) + Missing ColorOS/MTK Service Types + Final AVCs
    a('; --- Boot19 Enforcing Fixes: SIM Signal Bar + ColorOS/MTK Service Labels + Remaining AVCs ---')
    # AppRadio / OplusRadio AIDL & HIDL find for system_app (radio already has find on hal_radio_service)
    if 'hal_radio_service' in known_31:
        a('(allow system_app_31_0 hal_radio_service (service_manager (find)))')
    if 'mtk_hal_rild_hwservice' in known_31:
        a('(allow system_app_31_0 mtk_hal_rild_hwservice (hwservice_manager (find)))')

    # Declare missing ColorOS / MTK probe service types so callers get clean ENOENT instead of SELinux SecurityException
    boot19_aidl_services = [
        ('hal_sendextcamcmd_service', ['cameraserver_31_0'], []),
        ('mtk_hal_nvramagent_service', ['oplus_hal_engineer_default'], []),
        ('hal_oplus_misc_aidl_service', ['system_server_31_0'], []),
        ('mtk_hal_audio_service', ['audioserver_31_0'], []),
        ('hal_commcenter_service', ['system_app_31_0'], []),
        ('hal_feature_irisfeature_service', ['system_server_31_0', 'surfaceflinger_31_0'], []),
        ('hal_subsys_service', ['system_app_31_0'], []),
        ('oplus_supplicant_aidl_hal_service', ['system_server_31_0'], []),
        ('oplus_wifi_aidl_hal_service', ['system_server_31_0'], []),
        ('hal_oplus_handle_factory_service', ['stats'], []),
        ('hal_oplus_rpmh_aidl_service', ['system_app_31_0', 'system_server_31_0'], []),
        ('hal_gameopt_aidl_service', ['oiface_31_0'], []),
        ('dvs_aidl_service', ['system_app_31_0'], []),
        ('mtk_hal_composer_ext_service', ['surfaceflinger_31_0'], []),
        ('mtk_hal_power_service', ['surfaceflinger_31_0', 'system_server_31_0'], []),
        ('mtk_hal_videotelephony_service', ['vtservice_31_0'], []),
        ('mtk_hal_mbrain_service', ['bootanim_31_0', 'priv_app_31_0', 'surfaceflinger_31_0'], []),
        ('hal_transmessage_service', ['system_server_31_0'], []),
        ('commondcs_aidl_service', ['system_server_31_0'], ['system_server_31_0']),
        ('hal_oplus_hmbird_service', ['system_server_31_0'], []),
        ('hal_slc_service', ['system_server_31_0'], []),
        ('hal_cwb_service', ['surfaceflinger_31_0'], []),
        ('hal_olc_aidl_service', ['system_app_31_0'], []),
    ]
    for svc_t, finders, adders in boot19_aidl_services:
        if svc_t not in known_31:
            a(f'(type {svc_t})')
            a(f'(roletype object_r {svc_t})')
            if 'service_manager_type' in known_31:
                a(f'(typeattributeset service_manager_type ({svc_t}))')
            if 'hal_service_type' in known_31:
                a(f'(typeattributeset hal_service_type ({svc_t}))')
        for fdom in finders:
            if fdom in known_31:
                a(f'(allow {fdom} {svc_t} (service_manager (find)))')
        for adom in adders:
            if adom in known_31:
                a(f'(allow {adom} {svc_t} (service_manager (add)))')

    boot19_hwservices = [
        ('hal_display_iris_hwservice', ['surfaceflinger_31_0', 'system_server_31_0']),
        ('hal_transmessage_hwservice', ['system_server_31_0']),
        ('oplus_supplicant_hwservice', ['system_server_31_0']),
        ('oplus_wifi_hwservice', ['system_server_31_0']),
        ('hal_commcenter_hwservice', ['system_app_31_0', 'radio_31_0']),
        ('hal_oplus_rpmh_hwservice', ['system_app_31_0']),
        ('hal_oplus_handle_factory_hwservice', ['midasd_31_0', 'stats']),
    ]
    for hw_t, finders in boot19_hwservices:
        if hw_t not in known_31:
            a(f'(type {hw_t})')
            a(f'(roletype object_r {hw_t})')
            if 'hwservice_manager_type' in known_31:
                a(f'(typeattributeset hwservice_manager_type ({hw_t}))')
        for fdom in finders:
            if fdom in known_31:
                a(f'(allow {fdom} {hw_t} (hwservice_manager (find)))')

    # Remaining audited boot18 runtime AVCs
    for d in ('platform_app_31_0', 'platform_app_36'):
        if d in known_31 and 'oplus_fingerprint_prop_31_0' in known_31:
            a(f'(allow {d} oplus_fingerprint_prop_31_0 (file (getattr map open read)))')
    if 'sysfs_net_31_0' in known_31:
        a('(allow platform_app_31_0 sysfs_net_31_0 (dir (getattr open read search)))')
    if 'oplus_pmic_monitor_31_0' in known_31:
        a('(allow oplus_pmic_monitor_31_0 block_device_31_0 (dir (search)))')
    if 'batterysecret' in known_31:
        a('(allow batterysecret vendor_default_prop_31_0 (property_service (set)))')
        a('(allow batterysecret kmsg_device_31_0 (chr_file (getattr)))')
        a('(allow batterysecret system_prop_31_0 (file (getattr map open read)))')
    if 'midasd_31_0' in known_31:
        a('(allow midasd_31_0 mnt_user_file_31_0 (file (map)))')
    for d in ('traced_perf_31_0', 'stats', 'ostatsd', 'nandswap'):
        if d in known_31:
            a(f'(allow {d} proc_meminfo_31_0 (file (getattr open read)))')
    for ft in ('vm_data_file', 'protect_f_data_file', 'protect_s_data_file', 'nvdata_file'):
        if ft in known_31:
            a(f'(allow nandswap {ft} (dir (getattr search)))')
    a('(allow audioserver_31_0 exported_system_prop_31_0 (property_service (set)))')
    if 'gsm0710muxd' in known_31 and 'ctl_stop_prop_31_0' in known_31:
        a('(allow gsm0710muxd ctl_stop_prop_31_0 (property_service (set)))')
    if 'log_tag_prop_31_0' in known_31:
        a('(allow radio_31_0 log_tag_prop_31_0 (property_service (set)))')
    # Fix dev="dmabuf" unlabeled:filesystem getattr denials for apps (incl. SystemUI / Chromium / WebView)
    for appdom in ('priv_app_31_0', 'priv_app_36', 'platform_app_31_0', 'platform_app_36',
                   'untrusted_app_31_0', 'untrusted_app_32', 'isolated_app_31_0'):
        if appdom in known_31:
            a(f'(allow {appdom} unlabeled_31_0 (filesystem (getattr)))')
    # Boot20: allow init to cleanly umount /sys/kernel/security (SafeSetID compat on kernel < 5.10.256)
    if 'securityfs_31_0' in known_31:
        a('(allow init_31_0 securityfs_31_0 (dir (getattr open read search mounton)))')
        a('(allow init_31_0 securityfs_31_0 (filesystem (unmount getattr)))')
    a('')
    return '\n'.join(lines)


def build_staged():
    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)

    # 1. Copy base files from redmi_stock/vendor/etc/selinux/
    keep_from_redmi = [
        'plat_sepolicy_vers.txt',
        'plat_pub_versioned.cil',
        'vendor_mac_permissions.xml',
        'vendor_seapp_contexts',
        'vndservice_contexts',
        'selinux_denial_metadata',
        'vendor_file_contexts',
        'vendor_service_contexts',
        'vendor_hwservice_contexts',
        'vendor_property_contexts',
    ]
    for fn in keep_from_redmi:
        src = REDMI_SE / fn
        if src.exists():
            shutil.copy2(src, STAGE / fn)
    # Also include vendor_keystore2_key_contexts from stock_cos if present
    if (COS_SE / 'vendor_keystore2_key_contexts').exists():
        shutil.copy2(COS_SE / 'vendor_keystore2_key_contexts', STAGE / 'vendor_keystore2_key_contexts')

    known_31 = load_known_symbols()
    oplus_cil = build_oplus_cil(known_31)
    (STAGE / 'oplus_cos_port_31.cil').write_text(oplus_cil)

    # 2. Append oplus_cos_port_31.cil to vendor_sepolicy.cil
    base_cil = (REDMI_SE / 'vendor_sepolicy.cil').read_text(errors='replace')
    (STAGE / 'vendor_sepolicy.cil').write_text(base_cil.rstrip() + '\n\n' + oplus_cil)

    # 3. Append Oplus AIDL service contexts
    vsc_add = """
# ColorOS 17 AIDL Widevine DRM + Oplus AIDL vendor/odm services (tanzanite port)
android.hardware.drm.IDrmFactory/widevine                                  u:object_r:hal_drm_service:s0
vendor.oplus.hardware.cryptoeng.ICryptoeng/default                         u:object_r:hal_cryptoeng_service:s0
vendor.oplus.hardware.urcc.IUrcc/default                                   u:object_r:hal_urcc_service:s0
vendor.oplus.hardware.performance.IPerformance/default                     u:object_r:hal_oplus_performance_service:s0
vendor.oplus.hardware.touch.IOplusTouch/default                            u:object_r:hal_oplus_touch_aidl_service:s0
vendor.oplus.hardware.charger.ICharger/default                             u:object_r:hal_charger_service:s0
vendor.oplus.hardware.ormsHalService.IOrmsAidlHalService/default           u:object_r:oplus_orms_aidl_hal_service:s0
vendor.oplus.hardware.power.powermonitor.IPowerMonitor/default             u:object_r:hal_oplus_powermonitor_service:s0
vendor.oplus.hardware.displaypanelfeature.IDisplayPanelFeature/default     u:object_r:oplus_hal_displaypanel_service:s0
vendor.oplus.hardware.stability.oplus_project.IOplusProject/default        u:object_r:hal_project_aidl_service:s0
vendor.oplus.hardware.nfc.IOplusNfc/default                                u:object_r:hal_oplus_nfc_service:s0
vendor.oplus.hardware.nfcExtns.INfcExtns/default                           u:object_r:hal_nfcextns_service:s0
vendor.oplus.hardware.engineer.IEngineer/default                           u:object_r:oplus_hal_engineer_service:s0

# ColorOS 17 Radio/IMS/NFC/GNSS + MTK/Oplus optional probe services (fixes SIM signal bar & boot18 AVCs)
vendor.oplus.hardware.radio.IRadioStable/OplusRadio0                       u:object_r:hal_radio_service:s0
vendor.oplus.hardware.radio.IRadioStable/OplusRadio1                       u:object_r:hal_radio_service:s0
vendor.oplus.hardware.appradioaidl.IAppRadioStable/OplusAppRadio0          u:object_r:hal_radio_service:s0
vendor.oplus.hardware.appradioaidl.IAppRadioStable/OplusAppRadio1          u:object_r:hal_radio_service:s0
iims_ext                                                                   u:object_r:radio_service:s0
vendor.nxp.nxpnfc_aidl.INxpNfc/default                                     u:object_r:hal_nfc_service:s0
vendor.nxp.nxpnfc_pnaidl.INxpNfc/default                                   u:object_r:hal_nfc_service:s0
vendor.mediatek.hardware.gnss.IMtkGnss/default                             u:object_r:hal_gnss_service:s0
vendor.oplus.hardware.sendextcamcmd.ISendExtCamCmdService/default          u:object_r:hal_sendextcamcmd_service:s0
vendor.mediatek.hardware.nvram.INvram/default                              u:object_r:mtk_hal_nvramagent_service:s0
vendor.oplus.hardware.misc.IOplusMisc/default                              u:object_r:hal_oplus_misc_aidl_service:s0
vendor.mediatek.hardware.audio.IMtkAudio/default                           u:object_r:mtk_hal_audio_service:s0
vendor.oplus.hardware.communicationcenter.IDmtpService/default             u:object_r:hal_commcenter_service:s0
vendor.pixelworks.hardware.feature.IIrisFeature/default                    u:object_r:hal_feature_irisfeature_service:s0
vendor.oplus.hardware.subsys_interface.subsys.ISubsys/default              u:object_r:hal_subsys_service:s0
vendor.oplus.hardware.subsys_interface.subsys_radio.ISubsysRadio/slot1     u:object_r:hal_subsys_service:s0
vendor.oplus.hardware.subsys_interface.subsys_radio.ISubsysRadio/slot2     u:object_r:hal_subsys_service:s0
vendor.oplus.hardware.wifi.supplicant.IOplusSupplicant/default             u:object_r:oplus_supplicant_aidl_hal_service:s0
vendor.oplus.hardware.wifi.IOplusWifiService/default                       u:object_r:oplus_wifi_aidl_hal_service:s0
vendor.oplus.hardware.handlefactory.IHandleFactory/default                 u:object_r:hal_oplus_handle_factory_service:s0
vendor.oplus.hardware.rpmh.IRpmh/default                                   u:object_r:hal_oplus_rpmh_aidl_service:s0
vendor.oplus.hardware.gameopt.IGameOptHalService/default                   u:object_r:hal_gameopt_aidl_service:s0
vendor.dolby.dvs.IDvs/default                                              u:object_r:dvs_aidl_service:s0
vendor.mediatek.hardware.composer_ext.IComposerExt/default                 u:object_r:mtk_hal_composer_ext_service:s0
vendor.mediatek.hardware.mtkpower.IMtkPowerService/default                 u:object_r:mtk_hal_power_service:s0
vendor.mediatek.hardware.videotelephony.IVideoTelephony/default            u:object_r:mtk_hal_videotelephony_service:s0
vendor.mediatek.hardware.mbrain.IMBrain/default                            u:object_r:mtk_hal_mbrain_service:s0
vendor.oplus.hardware.transmessage.ITransmessge/default                    u:object_r:hal_transmessage_service:s0
vendor.oplus.hardware.commondcs.ICommonDcsAidlHalService/default           u:object_r:commondcs_aidl_service:s0
vendor.oplus.hardware.hummingbird.IOplusHmbirdService/default              u:object_r:hal_oplus_hmbird_service:s0
vendor.oplus.hardware.slchalservice.ISlcHalService/default                 u:object_r:hal_slc_service:s0
vendor.oplus.hardware.cwb.ICwbService/default                              u:object_r:hal_cwb_service:s0
vendor.oplus.hardware.olc2.IOplusLogCore/default                           u:object_r:hal_olc_aidl_service:s0
"""
    (STAGE / 'vendor_service_contexts').write_text(
        (REDMI_SE / 'vendor_service_contexts').read_text(errors='replace').rstrip() + '\n' + vsc_add
    )

    # 4. Append Oplus HIDL hwservice contexts
    vhsc_add = """
# ColorOS 17 Oplus HIDL vendor/odm services (tanzanite port)
vendor.oplus.hardware.cryptoeng::ICryptoeng                                u:object_r:hal_cryptoeng_hwservice:s0
vendor.oplus.hardware.charger::ICharger                                    u:object_r:hal_charger_hwservice:s0
vendor.oplus.hardware.orms.ormsHalService::IOrmsHalService                 u:object_r:halService_orms_hwservice:s0
vendor.oplus.hardware.displaypanelfeature::IDisplayPanelFeature            u:object_r:oplus_hal_displaypanel_hwservice:s0
vendor.oplus.hardware.appradio::IOplusAppRadio                             u:object_r:mtk_hal_rild_hwservice:s0
vendor.pixelworks.hardware.feature::IIrisFeature                           u:object_r:hal_display_iris_hwservice:s0
vendor.oplus.hardware.transmessage::ITransmessge                           u:object_r:hal_transmessage_hwservice:s0
vendor.oplus.hardware.wifi.supplicant::IOplusSupplicant                    u:object_r:oplus_supplicant_hwservice:s0
vendor.oplus.hardware.wifi::IOplusWifiService                              u:object_r:oplus_wifi_hwservice:s0
vendor.oplus.hardware.communicationcenter_compat::IDmtpService             u:object_r:hal_commcenter_hwservice:s0
vendor.oplus.hardware.rpmh::IRpmh                                          u:object_r:hal_oplus_rpmh_hwservice:s0
vendor.oplus.hardware.handlefactory::IHandleFactory                        u:object_r:hal_oplus_handle_factory_hwservice:s0
"""
    (STAGE / 'vendor_hwservice_contexts').write_text(
        (REDMI_SE / 'vendor_hwservice_contexts').read_text(errors='replace').rstrip() + '\n' + vhsc_add
    )

    # 5. Append ColorOS bridge debug toggle + Oplus vendor properties
    vpc_add = """
# ColorOS 17 AIDL bridge runtime debug log toggle (0=quiet default, 1=verbose)
persist.vendor.cos.bridge.debug                                            u:object_r:vendor_cos_bridge_prop:s0 exact string

# ColorOS 17 Oplus vendor properties (note: ro.odm., odm., persist.odm. already in plat_property_contexts)
ro.vendor.oplus.                                                           u:object_r:vendor_oplus_prop:s0
vendor.oplus.                                                              u:object_r:vendor_oplus_prop:s0
persist.vendor.oplus.                                                      u:object_r:vendor_oplus_prop:s0
ro.vendor.config.oplus.                                                    u:object_r:vendor_oplus_prop:s0
ro.vendor.mtk_aod_support                                                  u:object_r:vendor_oplus_prop:s0 exact string
vendor.anc.fingerprint.                                                    u:object_r:vendor_fp_prop:s0
persist.camera.dualcal.state                                               u:object_r:vendor_mtkcam_prop:s0 exact string
vendor.sms.md.ready                                                        u:object_r:vendor_mtk_radio_prop:s0 exact string
vendor.media.vpp.oplus.version                                             u:object_r:vendor_oplus_prop:s0 exact string
"""
    (STAGE / 'vendor_property_contexts').write_text(
        (REDMI_SE / 'vendor_property_contexts').read_text(errors='replace').rstrip() + '\n' + vpc_add
    )

    # 6. Append exact file_contexts for our 9 bridges, 11 Oplus ODM services, data dirs & /dev/disp_feature
    # Note: match BOTH /(vendor|system/vendor)/odm/... AND /odm/... so symlinks & mount paths both resolve!
    vfc_add = r"""
# ColorOS 17 tanzanite AIDL bridges & Oplus vendor/odm services
/dev/disp_feature                                                          u:object_r:vendor_displayfeature_device:s0
/dev/socket/oplus_dnsproxyd                                                u:object_r:oplus_dnsproxyd_socket:s0
/data/vendor_de/[0-9]+/fpdata_cos(/.*)?                                    u:object_r:vendor_fingerprint_data_file:s0
/data/vendor_de/[0-9]+/cryptoeng(/.*)?                                     u:object_r:cryptoeng_data_file:s0
/data/vendor/urcc(/.*)?                                                    u:object_r:urcc_data_file:s0
/data/vendor/uah(/.*)?                                                     u:object_r:urcc_data_file:s0
/data/addon(/.*)?                                                          u:object_r:oplus_addon_data_file:s0

/(vendor|system/vendor)/bin/hw/android\.hardware\.vibrator-service\.tanzanite               u:object_r:hal_vibrator_default_exec:s0
/(vendor|system/vendor)/bin/hw/android\.hardware\.ir-service\.tanzanite                     u:object_r:hal_ir_default_exec:s0
/(vendor|system/vendor)/bin/hw/android\.hardware\.biometrics\.fingerprint-service\.tanzanite u:object_r:hal_fingerprint_default_exec:s0
/(vendor|system/vendor)/bin/hw/android\.hardware\.biometrics\.face-service\.tanzanite       u:object_r:hal_miface_default_exec:s0
/(vendor|system/vendor)/bin/hw/android\.hardware\.sensors-service\.multihal                 u:object_r:mtk_hal_sensors_exec:s0
/(vendor|system/vendor)/bin/hw/vendor-oplus-hardware-touch-V2-service                       u:object_r:hal_oplus_touch_aidl_default_exec:s0
/(vendor|system/vendor)/bin/hw/vendor\.xia\.display\.adaptor-V6@3\.0-service                u:object_r:oplus_hal_displaypanelfeature_exec:s0

/(odm|vendor/odm|system/vendor/odm)/bin/oplus_performance\.sh                               u:object_r:vendor_oplus_performance_shell_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.cryptoeng@1\.0-service  u:object_r:hal_cryptoeng_oplus_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.urcc-service            u:object_r:hal_urcc_default_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor-oplus-hardware-performance-V1-service     u:object_r:hal_oplus_performance_default_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor-oplus-hardware-performance-V1-service-stock u:object_r:hal_oplus_performance_default_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.charger-V6-service      u:object_r:hal_charger_oplus_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.ormsHalService-aidl-service u:object_r:oplus_orms_aidl_service_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor-oplus-hardware-power-powermonitor-V1-service u:object_r:hal_oplus_powermonitor_default_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.displaypanelfeature@1\.0-service u:object_r:oplus_hal_displaypanelfeature_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.stability\.oplus_project-V1-service u:object_r:hal_project_oplus_aidl_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.nfc_aidl-service        u:object_r:hal_oplus_nfc_default_exec:s0
/(odm|vendor/odm|system/vendor/odm)/bin/hw/vendor\.oplus\.hardware\.nfcExtns-service        u:object_r:hal_nfcextns_default_exec:s0
/(apex/vendor\.oplus\.hardware\.engineer\.aidl|vendor|odm)/bin/hw/vendor-oplus-hardware-engineer-V1-service u:object_r:oplus_hal_engineer_default_exec:s0

# ColorOS 17 AIBoost ODM SP-HAL libraries + MTK Neuron public libraries (AIUnit / AONService)
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost\.so                                    u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_llm\.so                                u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_neuron_delegate\.so                    u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_sr\.so                                 u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_sydet\.so                              u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_te\.so                                 u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/libaiboost_wechat_sr\.so                          u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/aiframe                                           u:object_r:vendor_public_lib_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/aiframe/libaiboost_litert\.so                     u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/aiframe/libaiboost_neuron_delegate\.so            u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/aiframe/libmtk_llm\.so                            u:object_r:same_process_hal_file:s0
/(odm|vendor/odm|system/vendor/odm)/lib64/aiframe/libtransformer_lite\.so                   u:object_r:same_process_hal_file:s0
/(vendor|system/vendor)/lib(64)?/(mt6789/)?libneuron_adapter_mgvi\.so                       u:object_r:same_process_hal_file:s0
/(vendor|system/vendor)/lib(64)?/libneuron_runtime\.6\.so                                   u:object_r:same_process_hal_file:s0
"""
    (STAGE / 'vendor_file_contexts').write_text(
        (REDMI_SE / 'vendor_file_contexts').read_text(errors='replace').rstrip() + '\n' + vfc_add
    )
    print(f"Staged complete Stock Redmi 31.0 Enforcing SELinux into {STAGE}")
    print(f"  oplus_cos_port_31.cil: {len(oplus_cil.splitlines())} lines")
    print(f"  vendor_sepolicy.cil: {(STAGE / 'vendor_sepolicy.cil').stat().st_size} bytes")


if __name__ == '__main__':
    build_staged()
