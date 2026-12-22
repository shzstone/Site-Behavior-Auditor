<?php
/**
 * Site Behavior Auditor 安全卸载清理脚本
 *
 * 默认安全保留数据表与配置，仅在后台设置勾选「删除插件时彻底清空所有 SBA 数据」时执行全量清理。
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// 1. 无论是否删除业务数据，始终清理定时任务与 Linux /dev/shm 临时分片
wp_clear_scheduled_hook('sba_daily_cleanup');
wp_clear_scheduled_hook('sba_weekly_optimize');
wp_clear_scheduled_hook('sba_periodic_flush');

if (PHP_OS_FAMILY !== 'Windows' && DIRECTORY_SEPARATOR !== '\\') {
    $ob = trim((string)ini_get('open_basedir'));
    $shm_allowed = ($ob === '');
    if (!$shm_allowed) {
        foreach (explode(PATH_SEPARATOR, $ob) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p === '/dev/shm' || $p === '/dev' || $p === '') {
                $shm_allowed = true;
                break;
            }
        }
    }
    if ($shm_allowed) {
        $shm_dir = '/dev/shm/sba_' . substr(md5(ABSPATH), 0, 8);
        if (@is_dir($shm_dir)) {
            $shm_files = @glob($shm_dir . '/*.json');
            if (is_array($shm_files)) {
                foreach ($shm_files as $sf) {
                    @unlink($sf);
                }
            }
            @rmdir($shm_dir);
        }
    }
}

$sba_opts = get_option('sba_settings', []);
$should_purge = is_array($sba_opts) && !empty($sba_opts['delete_data_on_uninstall']);

if (!$should_purge) {
    return;
}

global $wpdb;

// 2. 删除插件创建的 4 张数据表
$tables = [
    $wpdb->prefix . 'dis_stats',
    $wpdb->prefix . 'sba_blocked_log',
    $wpdb->prefix . 'sba_login_failures',
    $wpdb->prefix . 'sba_threat_summary',
];
foreach ($tables as $tbl) {
    $wpdb->query("DROP TABLE IF EXISTS `$tbl`");
}

// 3. 删除插件配置项、封禁名单、历史计数与临时缓存（仅匹配 sba_ 前缀，不影响其他插件）
$option_keys = [
    'sba_settings',
    'sba_smtp_settings',
    'sba_permanent_ban_list',
    'sba_temp_blocks_map',
    'sba_version',
    'sba_geo_cache_ver',
];
foreach ($option_keys as $ok) {
    delete_option($ok);
}

$like_patterns = [
    $wpdb->esc_like('sba_counter_') . '%',
    $wpdb->esc_like('sba_pv_flush_lock_') . '%',
    $wpdb->esc_like('_transient_sba_') . '%',
    $wpdb->esc_like('_transient_timeout_sba_') . '%',
];
foreach ($like_patterns as $like) {
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
        $like
    ));
}

// 4. 清理临时分片上传目录（保留 uploads 根目录安全）
$data_dir = WP_CONTENT_DIR . '/uploads/sba_ip_data';
$temp_dir = $data_dir . '/upload_temp';
if (is_dir($temp_dir)) {
    $tfiles = @glob($temp_dir . '/*');
    if (is_array($tfiles)) {
        foreach ($tfiles as $tf) {
            if (is_file($tf)) @unlink($tf);
        }
    }
    @rmdir($temp_dir);
}
