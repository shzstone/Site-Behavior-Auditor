<?php
/**
 * Plugin Name: 综合安全套件 (Site Behavior Auditor + Login Box + SMTP)
 * Description: 集成站点全行为审计、WAF 防护、iOS 风格登录/注册/忘记密码面板与 SMTP 邮件服务。
 * Version: 4.5.2
 * Author: Stone
 * Text Domain: site-behavior-auditor
 */

if (!defined('ABSPATH')) exit;

// ==================== 常量定义 ====================
define('SBA_VERSION', '4.5.2');
define('SBA_TEXT_DOMAIN', 'site-behavior-auditor');
define('SBA_IP_DATA_DIR', WP_CONTENT_DIR . '/uploads/sba_ip_data/');
define('SBA_IP_V4_FILE', SBA_IP_DATA_DIR . 'ip2region_v4.xdb');
define('SBA_IP_V6_FILE', SBA_IP_DATA_DIR . 'ip2region_v6.xdb');
define('SBA_CHUNK_SIZE_INITIAL', 2 * 1024 * 1024);
define('SBA_MIN_CHUNK_SIZE', 512 * 1024);
define('SBA_MAX_CHUNK_SIZE', 10 * 1024 * 1024);
define('SBA_PREFIX_PV', 'sba_counter_pv_today_');
define('SBA_PREFIX_UV', 'sba_counter_uv_today_');
define('SBA_PREFIX_BLOCKED', 'sba_counter_blocked_today_');
define('SBA_WRITE_LOCK_TTL', 600);
define('SBA_READ_CACHE_TTL', 600);
define('SBA_HEARTBEAT_SALT', 'sba_hb_salt_');
define('SBA_RAW_BODY_MAX_BYTES', 65536);

// ==================== 初始化与版本自动升级 ====================
add_action('init', 'sba_load_textdomain', 0);
function sba_load_textdomain() {
    load_plugin_textdomain(SBA_TEXT_DOMAIN, false, dirname(plugin_basename(__FILE__)) . '/languages');
}

$sba_lib_path = plugin_dir_path(__FILE__) . 'lib/ip2region/xdb/Searcher.class.php';
define('SBA_USE_OFFICIAL', file_exists($sba_lib_path));
if (SBA_USE_OFFICIAL) {
    require_once $sba_lib_path;
}

/**
 * 按需延迟读取原始请求体（限制最大 64KB，跳过文件上传和无 body 请求，避免大上传内存溢出）
 */
function sba_get_raw_post_data() {
    static $raw = null;
    if ($raw !== null) return $raw;

    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
        return $raw = '';
    }
    $content_type = strtolower($_SERVER['CONTENT_TYPE'] ?? '');
    if (strpos($content_type, 'multipart/form-data') !== false) {
        return $raw = '';
    }
    $data = @file_get_contents('php://input', false, null, 0, SBA_RAW_BODY_MAX_BYTES);
    return $raw = is_string($data) ? $data : '';
}

add_action('init', 'sba_maybe_upgrade', 0);
function sba_maybe_upgrade() {
    if (defined('WP_INSTALLING') && WP_INSTALLING) return;
    if (get_option('sba_version', '') !== SBA_VERSION) {
        sba_install();
    }
}

add_action('admin_notices', 'sba_admin_system_notices');
function sba_admin_system_notices() {
    if (!current_user_can('manage_options')) return;
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen) return;
    $is_sba_page = (
        strpos($screen->id, 'sba_') !== false ||
        strpos($screen->id, 'sba-') !== false ||
        strpos($screen->id, 'toplevel_page_sba_audit') !== false
    );
    if (!$is_sba_page) return;

    if (!SBA_USE_OFFICIAL) {
        echo '<div class="notice notice-warning is-dismissible"><p>⚠️ <strong>' . esc_html__('SBA 安全套件', SBA_TEXT_DOMAIN) . '</strong>：' .
            esc_html__('未检测到官方 ip2region 类库，已自动降级为内置简化版（仅支持 IPv4 查询）。如需完整 IPv6 支持，请将官方类库放置于', SBA_TEXT_DOMAIN) .
            ' <code>' . esc_html(plugin_dir_path(__FILE__) . 'lib/ip2region/xdb/Searcher.class.php') . '</code>。</p></div>';
    }

    $opts = sba_get_all_options();
    if (!empty($opts['enable_login_lock']) && empty($opts['emergency_entrance_key'])) {
        $settings_url = admin_url('admin.php?page=sba_settings');
        echo '<div class="notice notice-info is-dismissible"><p>🔑 <strong>' . esc_html__('SBA 安全提示', SBA_TEXT_DOMAIN) . '</strong>：' .
            esc_html__('您已启用登录入口物理封锁，但尚未设置「应急密钥」。强烈建议前往', SBA_TEXT_DOMAIN) .
            ' <a href="' . esc_url($settings_url) . '">' . esc_html__('防御设置', SBA_TEXT_DOMAIN) . '</a> ' .
            esc_html__('生成应急密钥并确认已添加 [sba_login_box] 登录面板，以防 IP 变动导致无法登录。', SBA_TEXT_DOMAIN) . '</p></div>';
    }

    // Docker / 反代环境未切换 IP 信任来源的主动提醒
    $ip_source = (string)($opts['ip_source'] ?? 'REMOTE_ADDR');
    $remote = sba_extract_clean_ip($_SERVER['REMOTE_ADDR'] ?? '');
    $has_proxy_hdr = !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_REAL_IP']) || !empty($_SERVER['HTTP_X_FORWARDED_FOR']);
    if ($ip_source === 'REMOTE_ADDR' && $remote !== '' && sba_is_internal_ip($remote) && $has_proxy_hdr) {
        $settings_url = admin_url('admin.php?page=sba_settings');
        echo '<div class="notice notice-warning"><p>🐳 <strong>' . esc_html__('SBA Docker / 反代配置提醒', SBA_TEXT_DOMAIN) . '</strong>：' .
            esc_html(sprintf(__('检测到服务器位于容器/反向代理之后（REMOTE_ADDR 为内网 IP %s 且存在代理转发头），但当前「IP 信任来源」仍为 REMOTE_ADDR。请尽快前往', SBA_TEXT_DOMAIN), $remote)) .
            ' <a href="' . esc_url($settings_url) . '">' . esc_html__('防御设置', SBA_TEXT_DOMAIN) . '</a> ' .
            esc_html__('切换为 Cloudflare 或 Nginx 转发，以便准确识别公网访客真实 IP。', SBA_TEXT_DOMAIN) . '</p></div>';
    }
}

// ==================== 默认配置与数据库安装 ====================
function sba_get_default_settings() {
    return [
        'auto_block_limit'        => 60,
        'auto_ban_threshold'      => 0,
        'log_retention_days'      => 30,
        'custom_login_url'        => '',
        'enable_alert_email'      => 1,
        'trust_internal_ip'       => 1,
        'cache_mode'              => 'auto',
        'delete_data_on_uninstall'=> 0,
        'evil_paths'              => '',
        'block_target_url'        => '',
        'user_whitelist'          => '',
        'ip_whitelist'            => '',
        'emergency_entrance_key'  => '',
        'scraper_paths'           => 'feed=|rest_route=|[\?&]m=|\?p=',
        'enable_cookie_check'     => 1,
        'enable_login_lock'       => 1,
        'enable_rest_lock'        => 1,
        'rest_whitelist'          => '',
        'ssrf_prevent_dns_rebind' => 1,
        'outbound_whitelist'      => '',
        'ssrf_blacklist'          => '',
        'enable_ajax_patch'       => 0,
        'ip_source'               => 'REMOTE_ADDR',
    ];
}

add_filter('cron_schedules', 'sba_register_cron_schedules');
function sba_register_cron_schedules($schedules) {
    if (!isset($schedules['sba_five_minutes'])) {
        $schedules['sba_five_minutes'] = [
            'interval' => 300,
            'display'  => __('每 5 分钟 (SBA 异步刷库)', SBA_TEXT_DOMAIN),
        ];
    }
    return $schedules;
}

add_action('sba_periodic_flush', 'sba_run_periodic_flush');
function sba_run_periodic_flush() {
    $today = current_time('Y-m-d');
    $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
    if (sba_acquire_flush_lock($yesterday)) {
        try {
            sba_flush_all_buffers($yesterday);
        } finally {
            sba_release_flush_lock($yesterday);
        }
    }
    if (sba_acquire_flush_lock($today)) {
        try {
            sba_flush_all_buffers($today);
        } finally {
            sba_release_flush_lock($today);
        }
    }
    sba_flush_block_buffers();
}

register_activation_hook(__FILE__, 'sba_install');
function sba_install() {
    if (!file_exists(SBA_IP_DATA_DIR)) {
        wp_mkdir_p(SBA_IP_DATA_DIR);
    }
    if (!file_exists(SBA_IP_DATA_DIR . '.htaccess')) {
        $htaccess = "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n";
        @file_put_contents(SBA_IP_DATA_DIR . '.htaccess', $htaccess);
    }
    if (!file_exists(SBA_IP_DATA_DIR . 'index.php')) {
        @file_put_contents(SBA_IP_DATA_DIR . 'index.php', "<?php\n// Silence is golden.\n");
    }

    global $wpdb;
    $charset = $wpdb->get_charset_collate();

    $tables = [
        "CREATE TABLE {$wpdb->prefix}dis_stats (
            id BIGINT NOT NULL AUTO_INCREMENT,
            ip VARCHAR(45) NOT NULL DEFAULT '',
            url TEXT,
            visit_date DATE NOT NULL,
            visit_hour TINYINT NOT NULL DEFAULT 0,
            pv INT NOT NULL DEFAULT 1,
            last_visit DATETIME NOT NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY ip_date_url (ip, visit_date, url(191)),
            KEY idx_composite (visit_date, visit_hour, last_visit),
            KEY idx_lookup (visit_date, last_visit),
            KEY idx_last_visit (last_visit)
        ) $charset;",
        "CREATE TABLE {$wpdb->prefix}sba_blocked_log (
            id BIGINT NOT NULL AUTO_INCREMENT,
            ip VARCHAR(45) NOT NULL DEFAULT '',
            reason VARCHAR(100) NOT NULL DEFAULT '',
            target_url TEXT,
            block_time DATETIME NOT NULL,
            PRIMARY KEY  (id),
            KEY idx_block_time (block_time),
            KEY idx_ip (ip)
        ) $charset;",
        "CREATE TABLE {$wpdb->prefix}sba_login_failures (
            id BIGINT NOT NULL AUTO_INCREMENT,
            ip VARCHAR(45) NOT NULL,
            failed_count INT NOT NULL DEFAULT 0,
            last_failed_time DATETIME NULL,
            banned_until DATETIME NULL,
            request_count INT NOT NULL DEFAULT 0,
            last_request_time DATETIME NULL,
            PRIMARY KEY  (id),
            UNIQUE KEY uk_ip (ip)
        ) $charset;",
        "CREATE TABLE {$wpdb->prefix}sba_threat_summary (
            ip VARCHAR(45) NOT NULL,
            total_blocks INT NOT NULL DEFAULT 0,
            last_block_time DATETIME NOT NULL,
            PRIMARY KEY  (ip),
            KEY idx_total_blocks (total_blocks)
        ) $charset;"
    ];

    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    foreach ($tables as $sql) {
        dbDelta($sql);
    }

    if (version_compare(get_option('sba_version', '0'), '2.0', '<')) {
        $wpdb->query("DROP TABLE IF EXISTS {$wpdb->prefix}sba_ip_data");
        delete_option('sba_geo_v1');
    }

    $defaults = sba_get_default_settings();
    $cur = get_option('sba_settings', []);
    if (!is_array($cur) || empty($cur)) {
        update_option('sba_settings', $defaults, true);
    } else {
        $updated = false;
        foreach ($defaults as $k => $v) {
            if (!array_key_exists($k, $cur)) {
                $cur[$k] = $v;
                $updated = true;
            }
        }
        if (isset($cur['login_slug'])) {
            unset($cur['login_slug']);
            $updated = true;
        }
        if ($updated) {
            update_option('sba_settings', $cur, true);
        }
    }

    if (!get_option('sba_smtp_settings')) {
        update_option('sba_smtp_settings', [
            'smtp_host'       => '',
            'smtp_port'       => 587,
            'smtp_encryption' => 'tls',
            'smtp_auth'       => 1,
            'smtp_username'   => '',
            'smtp_password'   => '',
            'from_email'      => '',
            'from_name'       => '',
        ], false);
    }

    $summary_count = (int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}sba_threat_summary");
    if ($summary_count === 0) {
        $cutoff = wp_date('Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS);
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->prefix}sba_threat_summary (ip, total_blocks, last_block_time)
             SELECT ip, COUNT(*), MAX(block_time)
             FROM {$wpdb->prefix}sba_blocked_log
             WHERE ip != '' AND block_time > %s
             GROUP BY ip
             ON DUPLICATE KEY UPDATE total_blocks = VALUES(total_blocks), last_block_time = VALUES(last_block_time)",
            $cutoff
        ));
    }

    update_option('sba_version', SBA_VERSION, true);

    // 预初始化高频校验 option（<=5000 条启用 autoload），消除无 Redis/APCu 站点每次请求的 notoptions SQL 查询
    if (get_option('sba_temp_blocks_map', null) === null) {
        add_option('sba_temp_blocks_map', [], '', 'yes');
    }
    $existing_bans = get_option('sba_permanent_ban_list', null);
    if ($existing_bans === null) {
        add_option('sba_permanent_ban_list', [], '', 'yes');
    } elseif (is_array($existing_bans)) {
        $trust_internal = (int)($cur['trust_internal_ip'] ?? 1) === 1;
        $cleaned_bans = [];
        foreach ($existing_bans as $b_item) {
            $b_str = trim((string)$b_item);
            if ($b_str === '') continue;
            if (strpos($b_str, '/') === false && sba_is_cf_official_ip($b_str)) continue;
            if ($trust_internal && strpos($b_str, '/') === false && sba_is_internal_ip($b_str)) continue;
            $cleaned_bans[] = $b_str;
        }
        $cleaned_bans = array_values(array_unique($cleaned_bans));
        update_option('sba_permanent_ban_list', $cleaned_bans, count($cleaned_bans) <= 5000);
    }

    if (!wp_next_scheduled('sba_daily_cleanup')) {
        wp_schedule_event(time(), 'daily', 'sba_daily_cleanup');
    }
    if (!wp_next_scheduled('sba_weekly_optimize')) {
        wp_schedule_event(strtotime('next sunday 3:00'), 'weekly', 'sba_weekly_optimize');
    }
    if (!wp_next_scheduled('sba_periodic_flush')) {
        wp_schedule_event(time() + 300, 'sba_five_minutes', 'sba_periodic_flush');
    }

    $today = current_time('Y-m-d');
    if (get_option(SBA_PREFIX_PV . $today) === false) {
        update_option(SBA_PREFIX_PV . $today, 0, false);
    }
}

register_deactivation_hook(__FILE__, 'sba_on_deactivation');
function sba_on_deactivation() {
    $today = current_time('Y-m-d');
    $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
    if (function_exists('sba_flush_all_buffers')) {
        sba_flush_all_buffers($yesterday);
        sba_flush_all_buffers($today);
    }
    if (function_exists('sba_flush_block_buffers')) {
        sba_flush_block_buffers();
    }
    sba_release_flush_lock($today);
    sba_release_flush_lock($yesterday);
    if (function_exists('sba_shm_cleanup')) {
        sba_shm_cleanup();
    }
    wp_clear_scheduled_hook('sba_daily_cleanup');
    wp_clear_scheduled_hook('sba_weekly_optimize');
    wp_clear_scheduled_hook('sba_periodic_flush');
}

/**
 * 分批删除过期记录（每批 LIMIT 5000，最多 20 批），避免百万级大表大事务锁表
 */
function sba_chunked_delete($sql_with_limit, $param, $max_batches = 20) {
    global $wpdb;
    $total = 0;
    for ($i = 0; $i < $max_batches; $i++) {
        $affected = (int)$wpdb->query($wpdb->prepare($sql_with_limit, $param));
        $total += $affected;
        if ($affected < 5000) break;
    }
    return $total;
}

add_action('sba_daily_cleanup', 'sba_cleanup_old_data');
function sba_cleanup_old_data() {
    global $wpdb;
    $retention_days = max(7, min(180, (int)sba_get_option('log_retention_days', 30)));
    $cutoff_date = wp_date('Y-m-d', time() - $retention_days * DAY_IN_SECONDS);
    $cutoff_dt   = wp_date('Y-m-d H:i:s', time() - $retention_days * DAY_IN_SECONDS);

    // 先把昨日残留缓冲与安全日志缓冲落库，避免跨天丢数据
    $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
    sba_flush_all_buffers($yesterday);
    sba_flush_block_buffers();

    $del_stats   = sba_chunked_delete("DELETE FROM {$wpdb->prefix}dis_stats WHERE visit_date < %s LIMIT 5000", $cutoff_date);
    $del_blocked = sba_chunked_delete("DELETE FROM {$wpdb->prefix}sba_blocked_log WHERE block_time < %s LIMIT 5000", $cutoff_dt);
    $del_login   = sba_chunked_delete(
        "DELETE FROM {$wpdb->prefix}sba_login_failures WHERE COALESCE(last_failed_time, last_request_time) < %s LIMIT 5000",
        $cutoff_dt
    );
    $del_threat  = sba_chunked_delete("DELETE FROM {$wpdb->prefix}sba_threat_summary WHERE last_block_time < %s LIMIT 5000", $cutoff_dt);

    for ($i = $retention_days + 1; $i <= $retention_days + 30; $i++) {
        $old_date = wp_date('Y-m-d', time() - $i * DAY_IN_SECONDS);
        delete_option(SBA_PREFIX_PV . $old_date);
        delete_option(SBA_PREFIX_UV . $old_date);
        delete_option(SBA_PREFIX_BLOCKED . $old_date);
        delete_option('sba_pv_flush_lock_' . $old_date);
    }

    // 分批清理 wp_options 中已过期的 SBA 临时缓存（_transient_sba_*），彻底防止无 Redis/APCu 站点 wp_options 膨胀
    $now_ts = time();
    $del_transients = 0;
    $timeout_like = $wpdb->esc_like('_transient_timeout_sba_') . '%';
    for ($tb = 0; $tb < 20; $tb++) {
        $expired_timeouts = $wpdb->get_col($wpdb->prepare(
            "SELECT option_name FROM {$wpdb->options}
             WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d
             LIMIT 500",
            $timeout_like,
            $now_ts
        ));
        if (!is_array($expired_timeouts) || empty($expired_timeouts)) break;
        $to_del_opts = [];
        foreach ($expired_timeouts as $tname) {
            $to_del_opts[] = $tname;
            $to_del_opts[] = '_transient_' . substr($tname, strlen('_transient_timeout_'));
        }
        $ph = implode(',', array_fill(0, count($to_del_opts), '%s'));
        $del_transients += (int)$wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name IN ($ph)",
            $to_del_opts
        ));
        if (count($expired_timeouts) < 500) break;
    }

    // 清理超过 24 小时未完成的残留分片上传文件
    $temp_dir = SBA_IP_DATA_DIR . 'upload_temp';
    if (is_dir($temp_dir)) {
        $files = @glob($temp_dir . '/*');
        if (is_array($files)) {
            $expire = time() - DAY_IN_SECONDS;
            foreach ($files as $f) {
                if (is_file($f) && @filemtime($f) < $expire) {
                    @unlink($f);
                }
            }
        }
    }

    sba_clear_trend_cache();
    return [
        'days'       => $retention_days,
        'stats'      => $del_stats,
        'blocked'    => $del_blocked,
        'login'      => $del_login,
        'threat'     => $del_threat,
        'transients' => $del_transients,
    ];
}

add_action('sba_weekly_optimize', 'sba_weekly_optimize');
function sba_weekly_optimize() {
    global $wpdb;
    $tables = [
        "{$wpdb->prefix}dis_stats",
        "{$wpdb->prefix}sba_blocked_log",
        "{$wpdb->prefix}sba_login_failures",
        "{$wpdb->prefix}sba_threat_summary"
    ];
    // 跳过超过 200MB 的超大表，避免 InnoDB 重建引发表级元数据锁卡顿线上业务
    $max_bytes = 200 * 1024 * 1024;
    foreach ($tables as $table) {
        $status = $wpdb->get_row($wpdb->prepare("SHOW TABLE STATUS LIKE %s", $table));
        $size = $status ? ((int)$status->Data_length + (int)$status->Index_length) : 0;
        if ($size > 0 && $size < $max_bytes) {
            $wpdb->query("OPTIMIZE TABLE `$table`");
        }
    }
}

// ==================== 多层高速内存缓存抽象层（Redis/Memcached -> PHP APCu -> Linux /dev/shm -> 零放大降级） ====================
function sba_cache_driver($force_refresh = false) {
    static $driver = null;
    if (!$force_refresh && $driver !== null) return $driver;
    if (sba_get_option('cache_mode', 'auto') === 'direct') {
        return $driver = 'none';
    }
    if (wp_using_ext_object_cache()) {
        return $driver = 'object_cache';
    }
    if (function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled()) {
        return $driver = 'apcu';
    }
    return $driver = 'none';
}

function sba_has_ram_cache() {
    return sba_cache_driver() !== 'none';
}

/**
 * 探测 Linux /dev/shm 内存文件系统（安全兼容 open_basedir 与 Windows，专为无 Redis/APCu 的 Docker 容器提供 0 SQL 内存限流与去重）
 */
function sba_shm_dir($force_refresh = false) {
    static $dir = null;
    if (!$force_refresh && $dir !== null) return $dir;
    if (PHP_OS_FAMILY === 'Windows' || DIRECTORY_SEPARATOR === '\\') {
        return $dir = '';
    }
    if (sba_get_option('cache_mode', 'auto') === 'direct') {
        return $dir = '';
    }
    $ob = trim((string)ini_get('open_basedir'));
    if ($ob !== '') {
        $allowed = false;
        foreach (explode(PATH_SEPARATOR, $ob) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p === '/dev/shm' || $p === '/dev' || $p === '') {
                $allowed = true;
                break;
            }
        }
        if (!$allowed) return $dir = '';
    }
    if (!@is_dir('/dev/shm') || !@is_writable('/dev/shm')) {
        return $dir = '';
    }
    $target = '/dev/shm/sba_' . substr(md5(ABSPATH), 0, 8);
    if (!@is_dir($target)) {
        @mkdir($target, 0700, true);
    }
    return $dir = (@is_dir($target) && @is_writable($target)) ? $target : '';
}

function sba_shm_rate_incr($key_seed, $bucket) {
    $dir = sba_shm_dir();
    if ($dir === '') return 0;
    $hash = md5((string)$key_seed);
    $shard = hexdec(substr($hash, 0, 2)) & 63; // 固定最多 64 个内存分片文件，永不耗尽 inode
    $file = $dir . '/rl_' . $shard . '.json';
    $fp = @fopen($file, 'c+b');
    if (!$fp) return 0;
    $count = 0;
    if (@flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $data = ($raw !== '' && $raw !== false) ? json_decode($raw, true) : null;
        if (!is_array($data) || (int)($data['b'] ?? 0) !== (int)$bucket || !isset($data['m']) || !is_array($data['m'])) {
            $data = ['b' => (int)$bucket, 'm' => []];
        }
        if (!isset($data['m'][$hash]) && count($data['m']) >= 500) {
            array_shift($data['m']);
        }
        $count = (int)($data['m'][$hash] ?? 0) + 1;
        $data['m'][$hash] = $count;
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, json_encode($data));
        fflush($fp);
        @flock($fp, LOCK_UN);
    }
    fclose($fp);
    return $count;
}

function sba_shm_dedup_touch($key_seed, $ttl = 15, $add_only = false) {
    $dir = sba_shm_dir();
    if ($dir === '') return null;
    $hash = md5((string)$key_seed);
    $shard = hexdec(substr($hash, 0, 2)) & 63;
    $file = $dir . '/dd_' . $shard . '.json';
    $fp = @fopen($file, 'c+b');
    if (!$fp) return null;
    $result = true;
    $now = time();
    if (@flock($fp, LOCK_EX)) {
        $raw = stream_get_contents($fp);
        $map = ($raw !== '' && $raw !== false) ? json_decode($raw, true) : null;
        if (!is_array($map)) $map = [];
        foreach ($map as $k => $exp) {
            if ((int)$exp <= $now) unset($map[$k]);
        }
        if ($add_only && isset($map[$hash])) {
            $result = false;
        } else {
            if (!isset($map[$hash]) && count($map) >= 400) {
                asort($map);
                $map = array_slice($map, -300, null, true);
            }
            $map[$hash] = $now + $ttl;
            $result = true;
        }
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, json_encode($map));
        fflush($fp);
        @flock($fp, LOCK_UN);
    }
    fclose($fp);
    return $result;
}

function sba_shm_cleanup() {
    if (PHP_OS_FAMILY === 'Windows' || DIRECTORY_SEPARATOR === '\\') return;
    $ob = trim((string)ini_get('open_basedir'));
    if ($ob !== '') {
        $allowed = false;
        foreach (explode(PATH_SEPARATOR, $ob) as $p) {
            $p = rtrim(trim($p), '/');
            if ($p === '/dev/shm' || $p === '/dev' || $p === '') {
                $allowed = true;
                break;
            }
        }
        if (!$allowed) return;
    }
    $dir = '/dev/shm/sba_' . substr(md5(ABSPATH), 0, 8);
    if (!@is_dir($dir)) return;
    $files = @glob($dir . '/*.json');
    if (is_array($files)) {
        foreach ($files as $f) @unlink($f);
    }
    @rmdir($dir);
}

function sba_ram_prefix() {
    static $prefix = null;
    if ($prefix === null) {
        $prefix = 'sba_' . substr(md5(ABSPATH), 0, 8) . '_';
    }
    return $prefix;
}

function sba_ram_get($key, &$found = null) {
    $drv = sba_cache_driver();
    if ($drv === 'object_cache') {
        return wp_cache_get($key, 'sba_buf', false, $found);
    }
    if ($drv === 'apcu') {
        $val = apcu_fetch(sba_ram_prefix() . $key, $ok);
        $found = (bool)$ok;
        return $ok ? $val : false;
    }
    $found = false;
    return false;
}

function sba_ram_set($key, $val, $ttl = 600) {
    $drv = sba_cache_driver();
    if ($drv === 'object_cache') {
        return wp_cache_set($key, $val, 'sba_buf', $ttl);
    }
    if ($drv === 'apcu') {
        return apcu_store(sba_ram_prefix() . $key, $val, $ttl);
    }
    return false;
}

function sba_ram_add($key, $val, $ttl = 600) {
    $drv = sba_cache_driver();
    if ($drv === 'object_cache') {
        return wp_cache_add($key, $val, 'sba_buf', $ttl);
    }
    if ($drv === 'apcu') {
        return apcu_add(sba_ram_prefix() . $key, $val, $ttl);
    }
    return false;
}

function sba_ram_incr($key, $ttl = 3600) {
    $drv = sba_cache_driver();
    if ($drv === 'object_cache') {
        if (wp_cache_add($key, 1, 'sba_buf', $ttl)) {
            return 1;
        }
        $res = wp_cache_incr($key, 1, 'sba_buf');
        if ($res === false) {
            wp_cache_set($key, 1, 'sba_buf', $ttl);
            return 1;
        }
        return (int)$res;
    }
    if ($drv === 'apcu') {
        $ak = sba_ram_prefix() . $key;
        if (apcu_add($ak, 1, $ttl)) {
            return 1;
        }
        $res = apcu_inc($ak, 1, $ok);
        if (!$ok) {
            apcu_store($ak, 1, $ttl);
            return 1;
        }
        return (int)$res;
    }
    return 0;
}

function sba_ram_delete($key) {
    $drv = sba_cache_driver();
    if ($drv === 'object_cache') {
        return wp_cache_delete($key, 'sba_buf');
    }
    if ($drv === 'apcu') {
        return apcu_delete(sba_ram_prefix() . $key);
    }
    return false;
}

// ==================== 基础工具函数（IP / CIDR / 白名单 / 载荷检测） ====================
function sba_next_day($date) {
    $dt = \DateTimeImmutable::createFromFormat('!Y-m-d', (string)$date, new \DateTimeZone('UTC'));
    return $dt ? $dt->modify('+1 day')->format('Y-m-d') : date('Y-m-d', strtotime((string)$date . ' 12:00:00 +1 day'));
}

function sba_mysql_to_ts($mysql_dt) {
    if (empty($mysql_dt)) return 0;
    $dt = \DateTimeImmutable::createFromFormat('Y-m-d H:i:s', (string)$mysql_dt, wp_timezone());
    return $dt ? $dt->getTimestamp() : (int)strtotime((string)$mysql_dt);
}

function sba_get_all_options($force_refresh = false) {
    static $cached = null;
    if ($force_refresh || $cached === null) {
        $opts = get_option('sba_settings', []);
        $cached = is_array($opts) ? $opts : [];
    }
    return $cached;
}
add_action('update_option_sba_settings', function () {
    sba_get_all_options(true);
    sba_cache_driver(true);
    sba_shm_dir(true);
    sba_ram_delete('compiled_wl');
    sba_is_ip_in_whitelist('', true);
}, 10, 0);
add_action('update_option_sba_permanent_ban_list', function () {
    sba_ram_delete('compiled_ban');
    sba_get_compiled_banlist(true);
}, 10, 0);

function sba_get_option($key, $default = '') {
    $opts = sba_get_all_options();
    return array_key_exists($key, $opts) && $opts[$key] !== '' ? $opts[$key] : $default;
}

function sba_parse_list($raw) {
    $normalized = str_replace(["\r\n", "\r", "\n"], ',', (string)$raw);
    return array_values(array_filter(array_map('trim', explode(',', $normalized)), static function ($v) {
        return $v !== '';
    }));
}

function sba_extract_clean_ip($raw) {
    $p = trim((string)$raw);
    if ($p === '') return '';
    // 处理 [2001:db8::1]:443 或 [2001:db8::1]
    if ($p[0] === '[') {
        $close = strpos($p, ']');
        if ($close !== false) {
            $p = substr($p, 1, $close - 1);
        }
    } elseif (strpos($p, ':') !== false && strpos($p, ':') === strrpos($p, ':')) {
        // 仅有一个冒号视为 IPv4:port
        $p = explode(':', $p, 2)[0];
    }
    return filter_var($p, FILTER_VALIDATE_IP) ? $p : '';
}

function sba_ip_in_cidr_list($ip, $list) {
    if (empty($ip) || empty($list)) return false;
    $ip_bin = @inet_pton($ip);
    if ($ip_bin === false) return false;

    // 自动解包 IPv4-mapped IPv6 (::ffff:a.b.c.d)，防止绕过 IPv4 黑白名单
    $mapped_v4_bin = null;
    if (strlen($ip_bin) === 16 && substr($ip_bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $mapped_v4_bin = substr($ip_bin, 12, 4);
    }

    foreach ($list as $range) {
        $range = trim((string)$range);
        if ($range === '') continue;

        if (strpos($range, '/') === false) {
            $range_bin = @inet_pton($range);
            if ($range_bin === false) continue;
            if ($range_bin === $ip_bin || ($mapped_v4_bin !== null && $range_bin === $mapped_v4_bin)) {
                return true;
            }
            continue;
        }

        $parts = explode('/', $range, 2);
        $subnet = trim($parts[0]);
        $mask_raw = trim($parts[1]);
        if ($subnet === '' || !ctype_digit($mask_raw)) continue;

        $subnet_bin = @inet_pton($subnet);
        if ($subnet_bin === false) continue;

        $subnet_len = strlen($subnet_bin);
        if ($subnet_len === strlen($ip_bin)) {
            $target_bin = $ip_bin;
        } elseif ($subnet_len === 4 && $mapped_v4_bin !== null) {
            $target_bin = $mapped_v4_bin;
        } else {
            // 严格隔离 IPv4 与 IPv6 CIDR，防止跨协议误匹配和 PHP 8 负位移崩溃
            continue;
        }

        $mask = (int)$mask_raw;
        $max_bits = $subnet_len * 8;
        if ($mask < 0 || $mask > $max_bits) continue;

        $full_bytes = intdiv($mask, 8);
        $rem_bits   = $mask % 8;
        $mask_bin   = str_repeat("\xff", $full_bytes);
        if ($rem_bits > 0) {
            $mask_bin .= chr((0xff << (8 - $rem_bits)) & 0xff);
        }
        $mask_bin = str_pad($mask_bin, $subnet_len, "\x00");

        if (($target_bin & $mask_bin) === ($subnet_bin & $mask_bin)) {
            return true;
        }
    }
    return false;
}

function sba_normalize_ip_canonical($ip) {
    $bin = @inet_pton((string)$ip);
    if ($bin === false) return '';
    if (strlen($bin) === 16 && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $bin = substr($bin, 12, 4);
    }
    return (string)@inet_ntop($bin);
}

function sba_compile_ip_rules($list) {
    $exact = [];
    $cidrs = [];
    foreach ((array)$list as $item) {
        $item = trim((string)$item);
        if ($item === '') continue;
        if (strpos($item, '/') === false) {
            $norm = sba_normalize_ip_canonical($item);
            if ($norm !== '') $exact[$norm] = true;
        } else {
            $cidrs[] = $item;
        }
    }
    return ['exact' => $exact, 'cidrs' => $cidrs];
}

function sba_ip_matches_compiled($ip, $compiled) {
    if (empty($compiled['exact']) && empty($compiled['cidrs'])) return false;
    $norm = sba_normalize_ip_canonical($ip);
    if ($norm !== '' && isset($compiled['exact'][$norm])) {
        return true;
    }
    return !empty($compiled['cidrs']) && sba_ip_in_cidr_list($ip, $compiled['cidrs']);
}

function sba_get_compiled_banlist($force_refresh = false) {
    static $local = null;
    if (!$force_refresh && $local !== null) return $local;
    if (!$force_refresh && sba_has_ram_cache()) {
        $cached = sba_ram_get('compiled_ban', $found);
        if ($found && is_array($cached)) return $local = $cached;
    }
    $raw = get_option('sba_permanent_ban_list', []);
    $compiled = sba_compile_ip_rules(is_array($raw) ? $raw : []);
    if (sba_has_ram_cache()) {
        sba_ram_set('compiled_ban', $compiled, 600);
    }
    return $local = $compiled;
}

function sba_is_internal_ip($ip = null) {
    $ip = $ip !== null ? $ip : sba_get_ip();
    if (empty($ip) || $ip === '0.0.0.0') return true;
    if ($ip === '127.0.0.1' || $ip === '::1') return true;
    // 完整覆盖 Docker 默认 172.16.0.0/12、K8s/Swarm 10.0.0.0/8、LAN 192.168.0.0/16、CGNAT 100.64.0.0/10、IPv6 ULA 及 ::ffff: 映射地址
    static $internal_cidrs = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
        '::/128', '::1', 'fc00::/7', 'fe80::/10',
    ];
    return sba_ip_in_cidr_list($ip, $internal_cidrs);
}

function sba_is_cf_official_ip($ip = null) {
    $ip = $ip !== null ? $ip : sba_get_ip();
    if (empty($ip) || $ip === '0.0.0.0') return false;

    static $cf_cidrs = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'
    ];
    return sba_ip_in_cidr_list($ip, $cf_cidrs);
}

/**
 * 严格遵循后台「IP 信任来源」配置获取真实访客 IP，防止恶意伪造代理头绕过防护
 */
function sba_get_ip($force_refresh = false) {
    static $cached_ip = null;
    if (!$force_refresh && $cached_ip !== null) {
        return $cached_ip;
    }

    $remote = sba_extract_clean_ip($_SERVER['REMOTE_ADDR'] ?? '');
    if ($remote === '') {
        $remote = '0.0.0.0';
    }

    $source = sba_get_option('ip_source', 'REMOTE_ADDR');
    $resolved = $remote;

    if ($source === 'HTTP_CF_CONNECTING_IP') {
        if (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) && ($remote === '0.0.0.0' || sba_is_cf_official_ip($remote) || sba_is_internal_ip($remote))) {
            $cf_ip = sba_extract_clean_ip($_SERVER['HTTP_CF_CONNECTING_IP']);
            if ($cf_ip !== '') {
                $resolved = $cf_ip;
            }
        }
    } elseif ($source === 'HTTP_X_REAL_IP') {
        if (!empty($_SERVER['HTTP_X_REAL_IP'])) {
            $real_ip = sba_extract_clean_ip($_SERVER['HTTP_X_REAL_IP']);
            if ($real_ip !== '') {
                $resolved = $real_ip;
            }
        }
    } elseif ($source === 'HTTP_X_FORWARDED_FOR') {
        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            // 从右向左扫描（最靠近受信任反代的节点），防止客户端在左侧伪造 XFF
            $parts = array_reverse(explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR']));
            $first_valid = '';
            foreach ($parts as $part) {
                $cand = sba_extract_clean_ip($part);
                if ($cand === '') continue;
                if ($first_valid === '') $first_valid = $cand;
                if (!sba_is_internal_ip($cand)) {
                    $resolved = $cand;
                    $first_valid = '';
                    break;
                }
            }
            if ($first_valid !== '') {
                $resolved = $first_valid;
            }
        }
    }

    $cached_ip = $resolved;
    return $cached_ip;
}

function sba_is_search_engine() {
    $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if ($ua === '') return false;
    static $bots = [
        'Googlebot', 'Baiduspider', 'bingbot', 'msnbot', 'BingPreview',
        'MicrosoftPreview', 'Sogou', 'YisouSpider', '360Spider',
        'YandexBot', 'Applebot', 'DuckDuckBot', 'DotBot', 'PetalBot', 'Bytespider'
    ];
    foreach ($bots as $b) {
        if (stripos($ua, $b) !== false) return true;
    }
    return false;
}

function sba_is_user_whitelisted() {
    if (!function_exists('wp_get_current_user')) return false;
    $user = wp_get_current_user();
    if (!$user || !$user->exists()) return false;
    if ((int)$user->ID === 1) return true;
    $list = sba_parse_list(sba_get_option('user_whitelist', ''));
    return in_array($user->user_login, $list, true);
}

/**
 * 纯 IP/CIDR 白名单匹配（O(1) 哈希表 + CIDR 预编译缓存，支持万级规则零性能损耗）
 */
function sba_is_ip_in_whitelist($ip, $force_refresh = false) {
    static $local = null;
    if ($force_refresh) {
        $local = null;
        if ($ip === '') return false;
    }
    if (empty($ip) || $ip === '0.0.0.0') return false;
    if ($local === null) {
        $found = false;
        if (sba_has_ram_cache()) {
            $cached = sba_ram_get('compiled_wl', $found);
            if ($found && is_array($cached)) $local = $cached;
        }
        if ($local === null) {
            $local = sba_compile_ip_rules(sba_parse_list(sba_get_option('ip_whitelist', '')));
            if (sba_has_ram_cache()) sba_ram_set('compiled_wl', $local, 600);
        }
    }
    return sba_ip_matches_compiled($ip, $local);
}

/**
 * 综合信任判定：豁免管理员、白名单用户、白名单 IP/CIDR，以及（默认开启）本机/Docker 内网容器 IP（172.16/12 等）
 */
function sba_is_ip_whitelisted($ip = null) {
    $current_ip = sba_get_ip();
    $checking_current = ($ip === null || $ip === $current_ip);
    $target_ip = $ip !== null ? $ip : $current_ip;

    if ($checking_current) {
        if (function_exists('current_user_can') && current_user_can('manage_options')) return true;
        if (sba_is_user_whitelisted()) return true;
    }

    if ((int)sba_get_option('trust_internal_ip', 1) === 1 && sba_is_internal_ip($target_ip)) {
        return true;
    }

    return sba_is_ip_in_whitelist($target_ip);
}

function sba_normalize_uri($raw_uri) {
    static $cache = [];
    $raw_uri = (string)$raw_uri;
    $key = md5($raw_uri);
    if (isset($cache[$key])) return $cache[$key];
    if (count($cache) > 64) $cache = [];

    $trusted = sba_is_ip_whitelisted();
    if (!$trusted && (stripos($raw_uri, '%00') !== false || strpos($raw_uri, "\0") !== false)) {
        sba_execute_block(__('空字节注入攻击', SBA_TEXT_DOMAIN));
    }

    $result = $raw_uri;
    $depth = 0;
    while ($depth++ < 5 && strpos($result, '%') !== false) {
        $decoded = rawurldecode($result);
        if (!$trusted && strpos($decoded, "\0") !== false) {
            sba_execute_block(__('空字节注入攻击', SBA_TEXT_DOMAIN));
        }
        if ($decoded === $result) break;
        $result = $decoded;
    }

    $result = preg_replace('#/+#', '/', $result);
    $result = preg_replace('#/\./#', '/', $result);
    $cache[$key] = $result;
    return $result;
}

function sba_flatten_input($data, &$out, $depth = 0) {
    if ($depth > 5 || count($out) > 200) return;
    if (is_string($data)) {
        if ($data !== '') $out[] = substr($data, 0, 8192);
        return;
    }
    if (is_array($data)) {
        foreach ($data as $v) {
            sba_flatten_input($v, $out, $depth + 1);
        }
    }
}

function sba_scan_malicious_payload() {
    $qs = (string)($_SERVER['QUERY_STRING'] ?? '');
    $post_body = sba_get_raw_post_data();
    if ($qs === '' && $post_body === '' && empty($_GET) && empty($_POST)) {
        return false;
    }

    $inputs = [];
    if ($qs !== '') {
        $inputs[] = $qs;
        $decoded_qs = rawurldecode($qs);
        if ($decoded_qs !== $qs) $inputs[] = $decoded_qs;
    }
    if ($post_body !== '') {
        $inputs[] = $post_body;
    }
    sba_flatten_input($_GET, $inputs);
    sba_flatten_input($_POST, $inputs);

    if (empty($inputs)) return false;
    $combined = implode("\n", $inputs);

    // 精准规则：避免把正常 URL 参数 (&id=, &cat=, &dir=) 和 Markdown 反引号误判为命令注入
    $pattern = '/'
        . '\b(?:system|exec|passthru|shell_exec|popen|proc_open|eval|assert|create_function|base64_decode|gzinflate)\s*\('
        . '|`[^`]{0,120}\b(?:ls|cat|dir|id|whoami|uname|curl|wget|bash|sh|nc|php|python|perl)\b[^`]{0,120}`'
        . '|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d+'
        . '|\bwaitfor\s+delay\b'
        . '|\bunion\s+(?:all\s+)?select\b'
        . '|\b(?:extractvalue|updatexml)\s*\('
        . '|information_schema\.'
        . '|\bload_file\s*\('
        . '|\binto\s+(?:outfile|dumpfile)\b'
        . '|(?:;|\|\||&&|\|)\s*(?:ls|cat|dir|id|whoami|uname|passwd|net\s+user)\b(?!\s*=)'
        . '|\bphpinfo\s*\('
        . '|\b(?:php|expect|phar|zip|zlib):\/\/'
        . '|data:\/\/text\/(?:plain|html)[^,\s]*base64'
        . '/i';

    return preg_match($pattern, $combined) === 1;
}

function sba_is_static_resource($uri_path) {
    static $exts = 'jpg|jpeg|png|gif|webp|svg|bmp|avif|css|js|map|ico|woff|woff2|ttf|eot|otf|mp4|webm|mp3|ogg|pdf';
    return (bool)preg_match('/\.(' . $exts . ')$/i', (string)$uri_path);
}

// ==================== 安全头与指纹抹除 ====================
add_action('init', 'sba_remove_version_fingerprints');
function sba_remove_version_fingerprints() {
    remove_action('wp_head', 'wp_generator');
    remove_action('wp_head', 'rsd_link');
    remove_action('wp_head', 'wlwmanifest_link');
    remove_action('wp_head', 'wp_shortlink_wp_head');
    if (sba_get_option('enable_rest_lock', 1)) {
        remove_action('wp_head', 'rest_output_link_wp_head', 10);
        remove_action('template_redirect', 'rest_output_link_header', 11);
    }
    add_filter('the_generator', '__return_empty_string');
    add_filter('style_loader_src', 'sba_remove_script_version', 9999);
    add_filter('script_loader_src', 'sba_remove_script_version', 9999);
    add_filter('wp_headers', 'sba_strip_pingback_header');
    if (!headers_sent()) {
        header_remove('X-Powered-By');
    }
}

function sba_strip_pingback_header($headers) {
    unset($headers['X-Pingback'], $headers['x-pingback']);
    return $headers;
}

function sba_remove_script_version($src) {
    if (is_admin() || !is_string($src) || $src === '') return $src;
    return strpos($src, 'ver=') !== false ? remove_query_arg('ver', $src) : $src;
}

add_action('send_headers', 'sba_security_headers');
function sba_security_headers() {
    if (headers_sent()) return;
    if (is_admin() && !defined('DOING_AJAX')) return;
    header('X-Frame-Options: SAMEORIGIN');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=(), usb=()');
    if (is_ssl()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
}

// ==================== REST API 目录锁与输出净化 ====================
function sba_is_rest_route_whitelisted($route) {
    $route = '/' . ltrim((string)$route, '/');
    if (strpos($route, '/sba_') === 0 || strpos($route, '/sba/') === 0) {
        return true;
    }
    $wl = sba_parse_list(sba_get_option('rest_whitelist', ''));
    foreach ($wl as $ns) {
        $ns_clean = '/' . trim($ns, '/');
        if ($ns_clean !== '/' && (stripos($route, $ns_clean . '/') === 0 || strcasecmp($route, $ns_clean) === 0)) {
            return true;
        }
    }
    return false;
}

add_filter('rest_endpoints', 'sba_disable_user_endpoints');
function sba_disable_user_endpoints($endpoints) {
    if (!sba_get_option('enable_rest_lock', 1)) return $endpoints;
    if (is_user_logged_in() || sba_is_ip_whitelisted()) return $endpoints;

    $blocked = [
        '/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)',
        '/wp/v2/posts', '/wp/v2/posts/(?P<id>[\d]+)',
        '/wp/v2/pages', '/wp/v2/pages/(?P<id>[\d]+)',
        '/wp/v2/comments', '/wp/v2/comments/(?P<id>[\d]+)',
        '/wp/v2/media', '/wp/v2/media/(?P<id>[\d]+)',
        '/wp/v2/types', '/wp/v2/types/(?P<type>[\w-]+)',
        '/wp/v2/taxonomies', '/wp/v2/taxonomies/(?P<taxonomy>[\w-]+)',
        '/wp/v2/settings', '/wp/v2/themes', '/wp/v2/themes/(?P<stylesheet>[\w-]+)',
        '/wp/v2/plugins', '/wp/v2/plugins/(?P<plugin>[\w-]+/[\w-]+)',
        '/wp/v2/blocks', '/wp/v2/blocks/(?P<id>[\d]+)',
        '/wp/v2/block-types', '/wp/v2/block-types/(?P<namespace>[\w-]+)/(?P<name>[\w-]+)',
        '/wp/v2/block-renderer/(?P<name>[\w-]+/[\w-]+)',
        '/wp/v2/search', '/wp/v2/categories', '/wp/v2/categories/(?P<id>[\d]+)',
        '/wp/v2/tags', '/wp/v2/tags/(?P<id>[\d]+)',
        '/wp/v2/font-families', '/wp/v2/font-families/(?P<id>[\d]+)',
        '/wp/v2/font-faces', '/wp/v2/font-faces/(?P<id>[\d]+)',
    ];
    foreach ($blocked as $r) {
        unset($endpoints[$r]);
    }
    return $endpoints;
}

add_filter('rest_pre_dispatch', 'sba_rest_pre_dispatch', 10, 3);
function sba_rest_pre_dispatch($result, $server, $request) {
    if (!sba_get_option('enable_rest_lock', 1)) return $result;
    if (is_user_logged_in() || sba_is_ip_whitelisted()) return $result;

    $route = (string)$request->get_route();
    if (sba_is_rest_route_whitelisted($route)) return $result;

    if ($route === '' || $route === '/' || $route === '/wp/v2' || preg_match('#^/wp/v2(?:/|$)#i', $route)) {
        return new WP_Error('rest_forbidden', __('REST API 访问受限', SBA_TEXT_DOMAIN), ['status' => 403]);
    }
    return $result;
}

add_action('rest_api_init', function () {
    add_filter('rest_prepare_post', 'sba_clean_rest_output', 10, 3);
    add_filter('rest_prepare_page', 'sba_clean_rest_output', 10, 3);
    add_filter('rest_prepare_comment', 'sba_clean_comment_output', 10, 3);
    add_filter('rest_post_dispatch', 'sba_rest_post_dispatch', 10, 3);
});

function sba_clean_rest_output($response, $post, $request) {
    if (!is_user_logged_in()) {
        $data = $response->get_data();
        if (is_array($data)) {
            $data['author'] = 0;
            foreach (['guid', 'content', 'title', 'excerpt'] as $field) {
                if (isset($data[$field]['rendered']) && is_string($data[$field]['rendered'])) {
                    $data[$field]['rendered'] = sba_mask_internal_ips($data[$field]['rendered']);
                }
            }
            $response->set_data($data);
        }
    }
    return $response;
}

function sba_clean_comment_output($response, $comment, $request) {
    if (!is_user_logged_in()) {
        $data = $response->get_data();
        if (is_array($data)) {
            $data['author'] = 0;
            $data['author_name'] = __('匿名访客', SBA_TEXT_DOMAIN);
            if (isset($data['content']['rendered']) && is_string($data['content']['rendered'])) {
                $data['content']['rendered'] = sba_mask_internal_ips($data['content']['rendered']);
            }
            $response->set_data($data);
        }
    }
    return $response;
}

function sba_rest_post_dispatch($response, $rest_server, $request) {
    if (!is_user_logged_in() && $response instanceof WP_HTTP_Response && $response->get_status() === 403) {
        $route = (string)$request->get_route();
        if (strpos($route, '/wp/v2/posts/') !== false && isset($request['password'])) {
            return new WP_REST_Response(null, 404);
        }
    }
    return $response;
}

function sba_mask_internal_ips($text) {
    if (!is_string($text) || $text === '') return $text;
    $home = home_url();
    $host = (string)parse_url($home, PHP_URL_HOST);
    if ($host === '') return $text;
    $text = preg_replace('#https?://((127\.\d+\.\d+\.\d+)|(10\.\d+\.\d+\.\d+)|(172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+)|(192\.168\.\d+\.\d+))(:\d+)?(/|$)#i', $home . '/', $text);
    $text = preg_replace('#https?://localhost(:\d+)?(/|$)#i', $home . '/', $text);
    $text = preg_replace('#//(127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2[0-9]|3[0-1])\.\d+\.\d+|192\.168\.\d+\.\d+)(:\d+)?(/|$)#i', '//' . $host . '/', $text);
    return $text;
}

// ==================== Cookie 验证、固定窗口速率限制与拦截执行 ====================
function sba_get_cookie_secret() {
    $nonce_salt = defined('NONCE_SALT') ? NONCE_SALT : 'sba_default_nonce_salt';
    $wp_salt = function_exists('wp_salt') ? wp_salt('nonce') : $nonce_salt;
    return [$nonce_salt, $wp_salt];
}

function sba_has_valid_cookie() {
    static $valid = null;
    if ($valid !== null) return $valid;

    $ip = sba_get_ip();
    $name = 'sba_human_' . md5($ip);
    if (empty($_COOKIE[$name]) || !is_string($_COOKIE[$name])) {
        return $valid = false;
    }
    list($nonce_salt, $salt) = sba_get_cookie_secret();
    $expected = hash_hmac('sha256', $ip . $nonce_salt, $salt);
    return $valid = hash_equals($expected, $_COOKIE[$name]);
}

function sba_set_human_cookie() {
    if (headers_sent()) return;
    $ip = sba_get_ip();
    $name = 'sba_human_' . md5($ip);
    list($nonce_salt, $salt) = sba_get_cookie_secret();
    $value = hash_hmac('sha256', $ip . $nonce_salt, $salt);
    $path = defined('COOKIEPATH') && COOKIEPATH ? COOKIEPATH : '/';
    $domain = defined('COOKIE_DOMAIN') ? COOKIE_DOMAIN : '';
    setcookie($name, $value, [
        'expires'  => time() + DAY_IN_SECONDS,
        'path'     => $path,
        'domain'   => $domain,
        'secure'   => is_ssl(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

/**
 * 零额外 SQL 临时封禁管理（RAM 缓存直查；无 RAM 缓存时归集到单个 autoload 映射表，正常访客 0 额外 SQL）
 */
function sba_is_temp_blocked($ip) {
    if (empty($ip) || $ip === '0.0.0.0') return false;
    $hash = md5($ip);
    if (sba_has_ram_cache()) {
        return (bool)sba_ram_get('tb_' . $hash);
    }
    $map = get_option('sba_temp_blocks_map', []);
    if (!is_array($map) || empty($map[$hash])) return false;
    return (int)$map[$hash] > time();
}

function sba_set_temp_block($ip, $ttl = 900) {
    if (empty($ip) || $ip === '0.0.0.0') return;
    if (sba_is_cf_official_ip($ip)) return;
    if ((int)sba_get_option('trust_internal_ip', 1) === 1 && sba_is_internal_ip($ip)) return;

    $hash = md5($ip);
    if (sba_has_ram_cache()) {
        sba_ram_set('tb_' . $hash, 1, $ttl);
        return;
    }
    $now = time();
    $map = get_option('sba_temp_blocks_map', []);
    if (!is_array($map)) $map = [];
    foreach ($map as $k => $exp) {
        if ((int)$exp <= $now) unset($map[$k]);
    }
    if (count($map) >= 500) {
        asort($map);
        $map = array_slice($map, -400, null, true);
    }
    $map[$hash] = $now + $ttl;
    update_option('sba_temp_blocks_map', $map, true);
}

function sba_clear_temp_block($ip) {
    if (empty($ip)) return;
    $hash = md5($ip);
    sba_ram_delete('tb_' . $hash);
    sba_ram_delete('lf_' . $hash);
    sba_ram_delete('xf_' . $hash);
    delete_transient('sba_temp_block_' . $hash);
    delete_transient('sba_temp_block_' . $ip);
    delete_transient('sba_login_fail_' . $hash);
    delete_transient('sba_xmlrpc_fail_' . $hash);

    $map = get_option('sba_temp_blocks_map', []);
    if (is_array($map) && isset($map[$hash])) {
        unset($map[$hash]);
        update_option('sba_temp_blocks_map', $map, true);
    }
}

/**
 * 固定 1 分钟时间窗口限流（Redis/Memcached -> APCu -> Linux /dev/shm 固定分片 -> Transient 兜底，最大限度免除 wp_options 写放大）
 */
function sba_check_rate_limit($ip, $limit) {
    $limit = (int)$limit;
    if ($limit <= 0) return false;

    $bucket = intdiv(time(), 60);
    $key = 'cc_' . md5($ip) . '_' . $bucket;

    if (sba_has_ram_cache()) {
        $count = sba_ram_incr($key, 65);
    } else {
        $shm_cnt = sba_shm_rate_incr($ip, $bucket);
        if ($shm_cnt > 0) {
            $count = $shm_cnt;
        } else {
            $t_key = 'sba_' . $key;
            $count = (int)get_transient($t_key) + 1;
            set_transient($t_key, $count, 65);
        }
    }

    return $count > $limit;
}

/**
 * 拦截日志与威胁计数写回引擎（RAM 8 分片队列 + 同 IP 刷屏采样去重 + 异步多行批量入库，抗高并发扫描风暴）
 */
function sba_record_block_log($ip, $reason, $target_url = null, $update_threat_summary = true, $immediate = false) {
    $now = current_time('mysql');
    $reason_str = function_exists('mb_substr') ? mb_substr((string)$reason, 0, 100, 'UTF-8') : substr((string)$reason, 0, 100);
    $url_str = $target_url !== null ? (string)$target_url : (string)($_SERVER['REQUEST_URI'] ?? '');
    $url_str = substr($url_str, 0, 2048);

    // 有高速内存缓存且非管理端强制即时写入：全走内存写缓冲，彻底消除攻击期间高频同步写库
    if (!$immediate && sba_has_ram_cache()) {
        $ip_hash = md5($ip);
        $minute_bucket = intdiv(time(), 60);
        $dedup_cnt = sba_ram_incr('blk_dd_' . md5($ip . '|' . $reason_str) . '_' . $minute_bucket, 70);

        // 1. 威胁计数（全量精准累加，不受日志采样影响）
        if ($update_threat_summary) {
            $thr_delta = sba_ram_incr('thr_cnt_' . $ip_hash, 7200);
            if ($thr_delta === 1) {
                $t_shard = hexdec($ip_hash[0]) % 8;
                $s_key = 'thr_sh_' . $t_shard;
                $list = sba_ram_get($s_key);
                if (!is_array($list)) $list = [];
                $list[$ip_hash] = ['ip' => $ip, 'time' => $now];
                sba_ram_set($s_key, $list, 7200);
            }
            sba_ram_set('thr_ts_' . $ip_hash, $now, 7200);

            // 内存中实时触发惯犯自动永久封禁（0 DB 查询）
            $auto_ban = (int)sba_get_option('auto_ban_threshold', 0);
            if ($auto_ban > 0 && $thr_delta >= $auto_ban && !sba_is_internal_ip($ip) && !sba_is_cf_official_ip($ip) && !sba_is_ip_in_whitelist($ip)) {
                sba_add_permanent_ban_ip($ip);
            }
        }

        // 2. 拦截明细（同 IP + 同原因每分钟最多记录 10 条明细样本，防止单 IP DDoS 撑爆 sba_blocked_log）
        if ($dedup_cnt <= 10) {
            $l_shard = hexdec($ip_hash[0]) % 8;
            $l_key = 'blk_sh_' . $l_shard;
            $rows = sba_ram_get($l_key);
            if (!is_array($rows)) $rows = [];
            if (count($rows) < 250) {
                $rows[] = [$ip, $reason_str, $url_str, $now];
                sba_ram_set($l_key, $rows, 7200);
            }
        }

        $today = substr($now, 0, 10);
        sba_ram_incr('blk_day_buf_' . $today, 7200);
        $pending = sba_ram_incr('blk_pending', 7200);
        $last_flush = (int)sba_ram_get('blk_last_flush');
        if ($pending >= 100 || (time() - $last_flush) >= 60) {
            sba_schedule_shutdown_flush(null, true);
        }
        return;
    }

    // 降级直写模式（或管理员手动操作）
    global $wpdb;
    $wpdb->insert(
        $wpdb->prefix . 'sba_blocked_log',
        [
            'ip'         => $ip,
            'reason'     => $reason_str,
            'target_url' => $url_str,
            'block_time' => $now,
        ],
        ['%s', '%s', '%s', '%s']
    );

    if ($update_threat_summary) {
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->prefix}sba_threat_summary (ip, total_blocks, last_block_time)
             VALUES (%s, 1, %s)
             ON DUPLICATE KEY UPDATE total_blocks = total_blocks + 1, last_block_time = %s",
            $ip,
            $now,
            $now
        ));

        $auto_ban = (int)sba_get_option('auto_ban_threshold', 0);
        if ($auto_ban > 0 && !sba_is_internal_ip($ip) && !sba_is_cf_official_ip($ip) && !sba_is_ip_in_whitelist($ip)) {
            $total_blocks = (int)$wpdb->get_var($wpdb->prepare(
                "SELECT total_blocks FROM {$wpdb->prefix}sba_threat_summary WHERE ip = %s",
                $ip
            ));
            if ($total_blocks >= $auto_ban) {
                sba_add_permanent_ban_ip($ip);
            }
        }
    }
}

function sba_add_permanent_ban_ip($ip) {
    if (sba_is_cf_official_ip($ip)) return;
    if ((int)sba_get_option('trust_internal_ip', 1) === 1 && sba_is_internal_ip($ip)) return;
    $compiled = sba_get_compiled_banlist();
    if (sba_ip_matches_compiled($ip, $compiled)) return;
    $ban_list = get_option('sba_permanent_ban_list', []);
    if (!is_array($ban_list)) $ban_list = [];
    if (!in_array($ip, $ban_list, true)) {
        $ban_list[] = $ip;
        update_option('sba_permanent_ban_list', $ban_list, count($ban_list) <= 5000);
        sba_ram_delete('compiled_ban');
        sba_get_compiled_banlist(true);
    }
}

/**
 * 批量刷写内存中的拦截日志与威胁汇总（2 条多行 SQL 替代数百条逐行写入）
 */
function sba_flush_block_buffers() {
    if (!sba_has_ram_cache()) return;
    if (!sba_ram_add('blk_flush_lock', time(), 60)) return;

    try {
        global $wpdb;
        $today = current_time('Y-m-d');

        // 1. 批量多行写入 sba_blocked_log
        $all_rows = [];
        for ($s = 0; $s < 8; $s++) {
            $l_key = 'blk_sh_' . $s;
            $rows = sba_ram_get($l_key);
            if (is_array($rows) && !empty($rows)) {
                sba_ram_delete($l_key);
                foreach ($rows as $row) {
                    $all_rows[] = $row;
                }
            }
        }
        if (!empty($all_rows)) {
            foreach (array_chunk($all_rows, 100) as $chunk) {
                $placeholders = [];
                $values = [];
                foreach ($chunk as $r) {
                    $placeholders[] = '(%s, %s, %s, %s)';
                    $values[] = (string)$r[0];
                    $values[] = (string)$r[1];
                    $values[] = (string)$r[2];
                    $values[] = (string)$r[3];
                }
                $sql = "INSERT INTO {$wpdb->prefix}sba_blocked_log (ip, reason, target_url, block_time) VALUES " . implode(', ', $placeholders);
                $wpdb->query($wpdb->prepare($sql, $values));
            }
        }

        // 2. 批量多行累加 sba_threat_summary 并检查累计惯犯自动封禁
        $threat_batch = [];
        for ($s = 0; $s < 8; $s++) {
            $s_key = 'thr_sh_' . $s;
            $items = sba_ram_get($s_key);
            if (is_array($items) && !empty($items)) {
                sba_ram_delete($s_key);
                foreach ($items as $ip_hash => $meta) {
                    $cnt = (int)sba_ram_get('thr_cnt_' . $ip_hash);
                    sba_ram_delete('thr_cnt_' . $ip_hash);
                    $last_ts = sba_ram_get('thr_ts_' . $ip_hash);
                    sba_ram_delete('thr_ts_' . $ip_hash);
                    if ($cnt > 0 && !empty($meta['ip'])) {
                        $threat_batch[] = [$meta['ip'], $cnt, is_string($last_ts) && $last_ts !== '' ? $last_ts : $meta['time']];
                    }
                }
            }
        }
        if (!empty($threat_batch)) {
            $auto_ban = (int)sba_get_option('auto_ban_threshold', 0);
            $check_ips = [];
            foreach (array_chunk($threat_batch, 100) as $chunk) {
                $placeholders = [];
                $values = [];
                foreach ($chunk as $tb) {
                    $placeholders[] = '(%s, %d, %s)';
                    $values[] = (string)$tb[0];
                    $values[] = (int)$tb[1];
                    $values[] = (string)$tb[2];
                    if ($auto_ban > 0) $check_ips[] = (string)$tb[0];
                }
                $sql = "INSERT INTO {$wpdb->prefix}sba_threat_summary (ip, total_blocks, last_block_time) VALUES "
                    . implode(', ', $placeholders)
                    . " ON DUPLICATE KEY UPDATE total_blocks = total_blocks + VALUES(total_blocks), last_block_time = GREATEST(last_block_time, VALUES(last_block_time))";
                $wpdb->query($wpdb->prepare($sql, $values));
            }

            if ($auto_ban > 0 && !empty($check_ips)) {
                $check_ips = array_values(array_unique($check_ips));
                foreach (array_chunk($check_ips, 100) as $ip_chunk) {
                    $ph = implode(',', array_fill(0, count($ip_chunk), '%s'));
                    $over_ips = $wpdb->get_col($wpdb->prepare(
                        "SELECT ip FROM {$wpdb->prefix}sba_threat_summary WHERE ip IN ($ph) AND total_blocks >= %d",
                        array_merge($ip_chunk, [$auto_ban])
                    ));
                    if (is_array($over_ips)) {
                        foreach ($over_ips as $oip) {
                            if (!sba_is_internal_ip($oip) && !sba_is_cf_official_ip($oip) && !sba_is_ip_in_whitelist($oip)) {
                                sba_add_permanent_ban_ip($oip);
                            }
                        }
                    }
                }
            }
        }

        $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
        sba_ram_delete('blk_pending');
        sba_ram_delete('blk_day_buf_' . $today);
        sba_ram_delete('blk_day_buf_' . $yesterday);
        sba_ram_set('blk_last_flush', time(), 7200);
        sba_ram_delete('snap_' . SBA_PREFIX_BLOCKED . $today);
        sba_ram_delete('snap_' . SBA_PREFIX_BLOCKED . $yesterday);
        sba_ram_delete('top_reasons_7d');
    } finally {
        sba_ram_delete('blk_flush_lock');
    }
}

function sba_execute_block($reason) {
    $ip = sba_get_ip();
    if (empty($ip) || $ip === '0.0.0.0') return;
    if (sba_is_ip_whitelisted($ip)) return;

    if (!defined('SBA_BLOCK_TRIGGERED')) {
        define('SBA_BLOCK_TRIGGERED', true);
    }

    $is_cf = sba_is_cf_official_ip($ip);
    $log_reason = $is_cf ? '[CF 放行审计] ' . $reason : $reason;
    // Cloudflare 官方节点只记审计日志，不计入威胁排行榜，避免干扰排行与诱发误封
    sba_record_block_log($ip, $log_reason, null, !$is_cf);

    // Cloudflare 官方节点：只审计记录不拦截，确保 CDN 健康检查穿透
    if ($is_cf) {
        return;
    }

    if (defined('DOING_AJAX') && DOING_AJAX) {
        wp_send_json_error(['message' => sprintf(__('🛡️ SBA 拦截：%s', SBA_TEXT_DOMAIN), $reason)], 403);
    }

    $url = trim((string)sba_get_option('block_target_url', ''));
    if ($url !== '' && filter_var($url, FILTER_VALIDATE_URL)) {
        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        $target_host = strtolower((string)parse_url($url, PHP_URL_HOST));
        $site_host = strtolower((string)parse_url(home_url(), PHP_URL_HOST));
        if (in_array($scheme, ['http', 'https'], true) && $target_host !== '' && $target_host !== $site_host) {
            wp_redirect($url, 302);
            exit;
        }
    }

    wp_die(
        esc_html(sprintf(__('🛡️ SBA 拦截：%s', SBA_TEXT_DOMAIN), $reason)),
        esc_html__('Security Block', SBA_TEXT_DOMAIN),
        ['response' => 403]
    );
}

// ==================== 蜜罐陷阱 ====================
add_action('wp_footer', 'sba_output_honeypot_links', 999);
function sba_output_honeypot_links() {
    if (is_user_logged_in() || sba_is_search_engine()) return;
    $salt = defined('NONCE_SALT') ? NONCE_SALT : 'sba_default_salt';
    $token = substr(md5(current_time('Y-m-d') . $salt), 0, 8);
    $param = 'sba_trap_' . $token;
    echo '<a href="' . esc_url(home_url('/?' . $param . '=1')) . '" style="display:none" aria-hidden="true" tabindex="-1" rel="nofollow">.</a>';
}

// ==================== 百万级高性能 16 分片异步写缓冲计数器引擎 ====================
function sba_acquire_flush_lock($date) {
    if (sba_has_ram_cache()) {
        return sba_ram_add('flush_lock_' . $date, time(), 120);
    }
    $lock_key = 'sba_pv_flush_lock_' . $date;
    $now = time();
    if (add_option($lock_key, $now, '', 'no')) {
        return true;
    }
    $lock_ts = (int)get_option($lock_key, 0);
    if ($lock_ts > 0 && ($now - $lock_ts) > 120) {
        delete_option($lock_key);
        return add_option($lock_key, $now, '', 'no');
    }
    return false;
}

function sba_release_flush_lock($date) {
    if (sba_has_ram_cache()) {
        sba_ram_delete('flush_lock_' . $date);
    } else {
        delete_option('sba_pv_flush_lock_' . $date);
    }
}

/**
 * 注册 shutdown 阶段异步刷盘（利用 fastcgi_finish_request 先返回响应给访客，实现 0ms 前端阻塞）
 */
function sba_schedule_shutdown_flush($pv_date = null, $flush_blocks = false) {
    static $registered = false;
    static $dates = [];
    static $do_blocks = false;

    if ($pv_date) $dates[$pv_date] = true;
    if ($flush_blocks) $do_blocks = true;

    if ($registered) return;
    $registered = true;

    add_action('shutdown', static function () use (&$dates, &$do_blocks) {
        if (!is_admin() && function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        }
        foreach (array_keys($dates) as $d) {
            if (sba_acquire_flush_lock($d)) {
                try {
                    sba_flush_all_buffers($d);
                } finally {
                    sba_release_flush_lock($d);
                }
            }
        }
        if ($do_blocks) {
            sba_flush_block_buffers();
        }
    }, 999);
}

function sba_flush_all_buffers($date) {
    if (!sba_has_ram_cache()) return;
    global $wpdb;

    $global_key = 'pv_buf_' . $date;
    $global_inc = (int)sba_ram_get($global_key);
    if ($global_inc > 0) {
        sba_ram_delete($global_key);
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')
             ON DUPLICATE KEY UPDATE option_value = CAST(option_value AS UNSIGNED) + %d",
            SBA_PREFIX_PV . $date,
            (string)$global_inc,
            $global_inc
        ));
    }

    // 遍历 16 分片，合并为每批 100 行的单条多行 INSERT ... ON DUPLICATE KEY UPDATE
    $batch_rows = [];
    $fallback_now = current_time('mysql');
    for ($shard = 0; $shard < 16; $shard++) {
        $s_key = 'trk_sh_' . $date . '_' . $shard;
        $hashes = sba_ram_get($s_key);
        if (!is_array($hashes) || empty($hashes)) continue;
        sba_ram_delete($s_key);

        foreach ($hashes as $hash => $_) {
            $inc = (int)sba_ram_get('trk_cnt_' . $hash);
            $meta = sba_ram_get('trk_meta_' . $hash);
            sba_ram_delete('trk_cnt_' . $hash);
            sba_ram_delete('trk_meta_' . $hash);
            if ($inc > 0 && is_array($meta) && !empty($meta[0]) && isset($meta[1])) {
                $visit_time = !empty($meta[2]) ? (string)$meta[2] : $fallback_now;
                $hour = (int)substr($visit_time, 11, 2);
                $batch_rows[] = [$meta[0], $meta[1], $date, $hour, $inc, $visit_time];
            }
        }
    }

    if (!empty($batch_rows)) {
        foreach (array_chunk($batch_rows, 100) as $chunk) {
            $placeholders = [];
            $values = [];
            foreach ($chunk as $r) {
                $placeholders[] = '(%s, %s, %s, %d, %d, %s)';
                $values[] = (string)$r[0];
                $values[] = (string)$r[1];
                $values[] = (string)$r[2];
                $values[] = (int)$r[3];
                $values[] = (int)$r[4];
                $values[] = (string)$r[5];
            }
            $sql = "INSERT INTO {$wpdb->prefix}dis_stats (ip, url, visit_date, visit_hour, pv, last_visit) VALUES "
                . implode(', ', $placeholders)
                . " ON DUPLICATE KEY UPDATE pv = pv + VALUES(pv), last_visit = GREATEST(last_visit, VALUES(last_visit))";
            $wpdb->query($wpdb->prepare($sql, $values));
        }
    }

    sba_ram_delete('trk_pending_' . $date);
    sba_ram_set('pv_last_flush_' . $date, time(), 7200);
    wp_cache_delete(SBA_PREFIX_PV . $date, 'options');
    sba_ram_delete('snap_' . SBA_PREFIX_PV . $date);
    sba_ram_delete('snap_' . SBA_PREFIX_UV . $date);
}

function sba_inc_pv($ip = null, $url = null) {
    $date = current_time('Y-m-d');
    $now_mysql = current_time('mysql');

    // Tier 1/2 (Redis/Memcached/APCu)：全内存 16 分片原子写缓冲，正常访客 0 数据库写入
    if (sba_has_ram_cache()) {
        sba_ram_incr('pv_buf_' . $date, 7200);

        $pending = 0;
        if ($ip && $url !== null && $url !== '') {
            $clean_url = substr((string)$url, 0, 2048);
            $track_hash = md5($ip . '|' . $clean_url . '|' . $date);
            $new_cnt = sba_ram_incr('trk_cnt_' . $track_hash, 7200);
            // 仅该 (IP, URL) 在本刷盘窗口首次出现时注册到对应分片索引，后续重复访问仅需 1 次原子 INCR！
            if ($new_cnt === 1) {
                sba_ram_set('trk_meta_' . $track_hash, [$ip, $clean_url, $now_mysql], 7200);
                $shard = hexdec($track_hash[0]);
                $s_key = 'trk_sh_' . $date . '_' . $shard;
                $list = sba_ram_get($s_key);
                if (!is_array($list)) $list = [];
                $list[$track_hash] = 1;
                sba_ram_set($s_key, $list, 7200);
                $pending = sba_ram_incr('trk_pending_' . $date, 7200);
            }
        }

        // 零点跨天补刷（每日只检查一次，不再每次 PV 都查昨日 key）
        if (!sba_ram_get('yday_chk_' . $date)) {
            sba_ram_set('yday_chk_' . $date, 1, DAY_IN_SECONDS);
            $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
            if ((int)sba_ram_get('pv_buf_' . $yesterday) > 0) {
                sba_schedule_shutdown_flush($yesterday, false);
            }
        }

        $now = time();
        $last_flush = (int)sba_ram_get('pv_last_flush_' . $date);
        if (($now - $last_flush) >= SBA_WRITE_LOCK_TTL || $pending >= 200) {
            sba_schedule_shutdown_flush($date, false);
        }
        return;
    }

    // Tier 3（无 Redis/Memcached/APCu 降级）：单条直写 dis_stats，彻底消除原先每 PV 写 8 次 wp_options transient 的写放大
    if ($ip && $url !== null && $url !== '') {
        global $wpdb;
        $clean_url = substr((string)$url, 0, 2048);
        $hour = (int)substr($now_mysql, 11, 2);
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->prefix}dis_stats (ip, url, visit_date, visit_hour, pv, last_visit)
             VALUES (%s, %s, %s, %d, 1, %s)
             ON DUPLICATE KEY UPDATE pv = pv + 1, last_visit = %s",
            $ip,
            $clean_url,
            $date,
            $hour,
            $now_mysql,
            $now_mysql
        ));
    }
}

function sba_get_counter($prefix, $date = null) {
    static $flushed_today = false;
    $today = current_time('Y-m-d');
    $date = $date ?: $today;
    $snap_key = 'snap_' . $prefix . $date;
    $is_admin = function_exists('current_user_can') && current_user_can('manage_options');
    $is_sba_admin = $is_admin && isset($_GET['page']) && (strpos($_GET['page'], 'sba_') !== false || strpos($_GET['page'], 'sba-') !== false);

    if ($is_sba_admin && $date === $today && !$flushed_today) {
        $flushed_today = true;
        if (sba_acquire_flush_lock($today)) {
            try {
                sba_flush_all_buffers($today);
            } finally {
                sba_release_flush_lock($today);
            }
        }
        sba_flush_block_buffers();
    }

    if (!$is_sba_admin || $date !== $today) {
        if (sba_has_ram_cache()) {
            $cached = sba_ram_get($snap_key, $found);
            if ($found) {
                $extra = 0;
                if ($date === $today && $prefix === SBA_PREFIX_PV) $extra = (int)sba_ram_get('pv_buf_' . $today);
                elseif ($date === $today && $prefix === SBA_PREFIX_BLOCKED) $extra = (int)sba_ram_get('blk_day_buf_' . $today);
                return (int)$cached + $extra;
            }
        } else {
            $cached = get_transient('sba_read_' . $snap_key);
            if ($cached !== false) return (int)$cached;
        }
    }

    global $wpdb;
    $db_base = 0;
    $buffer_val = 0;
    if ($prefix === SBA_PREFIX_PV) {
        $db_val = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s",
            $prefix . $date
        ));
        $stats_pv = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COALESCE(SUM(pv), 0) FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s",
            $date
        ));
        $db_base = max($db_val, $stats_pv);
        $buffer_val = ($date === $today && sba_has_ram_cache()) ? (int)sba_ram_get('pv_buf_' . $date) : 0;
    } elseif ($prefix === SBA_PREFIX_UV) {
        $db_base = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(DISTINCT ip) FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s",
            $date
        ));
    } else {
        $start_dt = $date . ' 00:00:00';
        $end_dt   = sba_next_day($date) . ' 00:00:00';
        $db_base = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}sba_blocked_log WHERE block_time >= %s AND block_time < %s",
            $start_dt,
            $end_dt
        ));
        $buffer_val = ($date === $today && sba_has_ram_cache()) ? (int)sba_ram_get('blk_day_buf_' . $today) : 0;
    }

    $ttl = ($date === $today) ? 120 : SBA_READ_CACHE_TTL;
    if (sba_has_ram_cache()) {
        // RAM 快照仅缓存数据库基数，读取时再叠加实时内存增量，彻底杜绝二次重复累加
        sba_ram_set($snap_key, $db_base, $ttl);
    } else {
        set_transient('sba_read_' . $snap_key, $db_base, $ttl);
    }
    return $db_base + $buffer_val;
}

function sba_get_online_count($force_refresh = false) {
    $ram_key = 'online_5m';
    if (!$force_refresh) {
        if (sba_has_ram_cache()) {
            $cached = sba_ram_get($ram_key, $found);
            if ($found) return (int)$cached;
        } else {
            $cached = get_transient('sba_' . $ram_key);
            if ($cached !== false) return (int)$cached;
        }
    }
    global $wpdb;
    $online_cutoff = wp_date('Y-m-d H:i:s', time() - 300);
    $online = (int)$wpdb->get_var($wpdb->prepare(
        "SELECT COUNT(DISTINCT ip) FROM {$wpdb->prefix}dis_stats WHERE last_visit > %s",
        $online_cutoff
    ));
    if (sba_has_ram_cache()) {
        sba_ram_set($ram_key, $online, 60);
    } else {
        set_transient('sba_' . $ram_key, $online, 60);
    }
    return $online;
}

function sba_get_pv($d = null) { return sba_get_counter(SBA_PREFIX_PV, $d); }
function sba_get_uv($d = null) { return sba_get_counter(SBA_PREFIX_UV, $d); }
function sba_get_blocked($d = null) { return sba_get_counter(SBA_PREFIX_BLOCKED, $d); }

/**
 * 批量聚合查询近 N 天趋势数据（3 条批量 SQL 覆盖 30 天全量 UV/PV/拦截，零循环查询）
 */
function sba_get_trend_data($days = 30, $force_refresh = false) {
    $days = max(1, min(90, (int)$days));
    $ram_key = 'trend_v6_' . $days;
    if (!$force_refresh) {
        if (sba_has_ram_cache()) {
            $cached = sba_ram_get($ram_key, $found);
            if ($found && is_array($cached) && isset($cached['labels'])) return $cached;
        } else {
            $cached = get_transient('sba_' . $ram_key);
            if (is_array($cached) && isset($cached['labels'])) return $cached;
        }
    }

    global $wpdb;
    $today = current_time('Y-m-d');
    $today_dt = \DateTimeImmutable::createFromFormat('!Y-m-d', $today, new \DateTimeZone('UTC'));
    $start_date = $today_dt ? $today_dt->modify('-' . ($days - 1) . ' days')->format('Y-m-d') : date('Y-m-d', strtotime($today . ' 12:00:00') - ($days - 1) * DAY_IN_SECONDS);
    $start_dt = $start_date . ' 00:00:00';

    $uv_map = [];
    $pv_map = [];
    $blocked_map = [];
    $opt_pv_map = [];

    $stats_rows = $wpdb->get_results($wpdb->prepare(
        "SELECT visit_date, COUNT(DISTINCT ip) AS uv, COALESCE(SUM(pv), 0) AS pv
         FROM {$wpdb->prefix}dis_stats
         WHERE visit_date >= %s
         GROUP BY visit_date",
        $start_date
    ));
    if (is_array($stats_rows)) {
        foreach ($stats_rows as $row) {
            $uv_map[$row->visit_date] = (int)$row->uv;
            $pv_map[$row->visit_date] = (int)$row->pv;
        }
    }

    $blocked_rows = $wpdb->get_results($wpdb->prepare(
        "SELECT DATE(block_time) AS b_date, COUNT(*) AS cnt
         FROM {$wpdb->prefix}sba_blocked_log
         WHERE block_time >= %s
         GROUP BY DATE(block_time)",
        $start_dt
    ));
    if (is_array($blocked_rows)) {
        foreach ($blocked_rows as $row) {
            $blocked_map[$row->b_date] = (int)$row->cnt;
        }
    }

    // 一次性批量查询 30 天 wp_options 历史 PV（避免循环执行 30 次 get_option SQL）
    $opt_names = [];
    $date_list = [];
    for ($i = $days - 1; $i >= 0; $i--) {
        $d = $today_dt ? $today_dt->modify("-{$i} days")->format('Y-m-d') : date('Y-m-d', strtotime($today . ' 12:00:00') - $i * DAY_IN_SECONDS);
        $date_list[] = $d;
        $opt_names[] = SBA_PREFIX_PV . $d;
    }
    if (!empty($opt_names)) {
        $ph = implode(',', array_fill(0, count($opt_names), '%s'));
        $opt_rows = $wpdb->get_results($wpdb->prepare(
            "SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name IN ($ph)",
            $opt_names
        ));
        if (is_array($opt_rows)) {
            $prefix_len = strlen(SBA_PREFIX_PV);
            foreach ($opt_rows as $orow) {
                $opt_pv_map[substr($orow->option_name, $prefix_len)] = (int)$orow->option_value;
            }
        }
    }

    $result = ['labels' => [], 'uv' => [], 'pv' => [], 'blocked' => []];
    foreach ($date_list as $d) {
        $opt_pv  = $opt_pv_map[$d] ?? 0;
        $buf_pv  = ($d === $today && sba_has_ram_cache()) ? (int)sba_ram_get('pv_buf_' . $d) : 0;
        $buf_blk = ($d === $today && sba_has_ram_cache()) ? (int)sba_ram_get('blk_day_buf_' . $d) : 0;

        $result['labels'][]  = $d;
        $result['uv'][]      = $uv_map[$d] ?? 0;
        $result['pv'][]      = max($opt_pv, $pv_map[$d] ?? 0) + $buf_pv;
        $result['blocked'][] = ($blocked_map[$d] ?? 0) + $buf_blk;
    }

    if (sba_has_ram_cache()) {
        sba_ram_set($ram_key, $result, SBA_READ_CACHE_TTL);
    } else {
        set_transient('sba_' . $ram_key, $result, SBA_READ_CACHE_TTL);
    }
    return $result;
}

function sba_clear_trend_cache() {
    foreach ([7, 14, 30, 50] as $d) {
        sba_ram_delete('trend_v6_' . $d);
        delete_transient('sba_trend_v6_' . $d);
        delete_transient('sba_trend_v5_' . $d);
        delete_transient('sba_trend_v4_' . $d);
    }
    sba_ram_delete('online_5m');
    sba_ram_delete('stats_card_html');
    sba_ram_delete('top_reasons_7d');
    delete_transient('sba_online_5m');
    delete_transient('sba_stats_card_html');
    delete_transient('sba_top_reasons_7d');
}

function sba_mask_ip($ip) {
    if (function_exists('current_user_can') && (current_user_can('manage_options') || sba_is_user_whitelisted())) {
        return $ip;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $parts = explode('.', $ip);
        if (count($parts) === 4) return $parts[0] . '.' . $parts[1] . '.***.***';
    } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $packed = @inet_pton($ip);
        if ($packed !== false) {
            $short = inet_ntop($packed);
            $parts = explode(':', $short);
            if (count($parts) >= 2) return $parts[0] . ':' . $parts[1] . ':***:***:***:***:***:***';
        }
    }
    return '***.***.***.***';
}

// ==================== 统一安全门禁与行为审计引擎（init 阶段：完整依赖已就绪且早于模板/登录处理） ====================
add_action('init', 'sba_early_security_gate', 1);
function sba_early_security_gate() {
    if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) return;

    $ip = sba_get_ip();
    $opts = sba_get_all_options();

    // 1. 应急密钥最高优先级（优先于永久封禁与临时封禁，确保管理员随时可一键解锁）
    $provided_key = isset($_GET['sba_key']) ? (string)wp_unslash($_GET['sba_key']) : '';
    $emergency_key = (string)($opts['emergency_entrance_key'] ?? '');
    if ($provided_key !== '' && $emergency_key !== '' && hash_equals($emergency_key, $provided_key)) {
        if (!empty($ip) && $ip !== '0.0.0.0') {
            $fresh_opts = get_option('sba_settings', []);
            if (!is_array($fresh_opts)) $fresh_opts = sba_get_default_settings();
            if (!sba_is_ip_in_whitelist($ip)) {
                $existing = trim((string)($fresh_opts['ip_whitelist'] ?? ''));
                $fresh_opts['ip_whitelist'] = $existing !== '' ? ($existing . "\n" . $ip) : $ip;
                update_option('sba_settings', $fresh_opts, true);
                wp_cache_delete('sba_settings', 'options');
            }
            // 同时自动解除该 IP 可能存在的永久封禁、临时封禁与登录失败锁定
            $ban_list = get_option('sba_permanent_ban_list', []);
            if (is_array($ban_list) && !empty($ban_list)) {
                $filtered = array_values(array_filter($ban_list, static function ($b) use ($ip) {
                    return !sba_ip_in_cidr_list($ip, [$b]);
                }));
                if (count($filtered) !== count($ban_list)) {
                    update_option('sba_permanent_ban_list', $filtered, count($filtered) <= 5000);
                }
            }
            sba_clear_temp_block($ip);
            sba_ram_delete('ios_st_' . md5($ip));
            global $wpdb;
            $wpdb->delete($wpdb->prefix . 'sba_login_failures', ['ip' => $ip], ['%s']);
        }
        wp_redirect(add_query_arg('sba_msg', 'whitelisted', home_url('/')));
        exit;
    }

    if (sba_is_ip_whitelisted($ip)) return;

    // 2. 永久封禁拦截（O(1) 预编译哈希表 + CIDR，自动豁免内网/Docker 与 Cloudflare 官方节点）
    $compiled_ban = sba_get_compiled_banlist();
    if (!sba_is_cf_official_ip($ip) && sba_ip_matches_compiled($ip, $compiled_ban)) {
        if (defined('DOING_AJAX') && DOING_AJAX) {
            wp_send_json_error(['message' => __('您的 IP 已被永久封禁。如有疑问，请联系管理员。', SBA_TEXT_DOMAIN)], 403);
        }
        wp_die(
            esc_html__('您的 IP 已被永久封禁。如有疑问，请联系管理员。', SBA_TEXT_DOMAIN),
            esc_html__('Access Denied', SBA_TEXT_DOMAIN),
            ['response' => 403]
        );
    }

    // 3. 临时封禁拦截（RAM 缓存 / 单 autoload 映射，正常访客 0 额外 SQL）
    if (sba_is_temp_blocked($ip)) {
        if (defined('DOING_AJAX') && DOING_AJAX) {
            wp_send_json_error(['message' => __('尝试次数太多，请稍后再试。', SBA_TEXT_DOMAIN)], 403);
        }
        wp_die(
            esc_html__('尝试次数太多，请稍后再试。', SBA_TEXT_DOMAIN),
            esc_html__('Too Many Requests', SBA_TEXT_DOMAIN),
            ['response' => 403]
        );
    }
}

function sba_track_frontend_visit($ip, $raw_uri) {
    if (defined('SBA_TRACKED') || sba_is_internal_ip($ip)) return;
    define('SBA_TRACKED', true);
    sba_inc_pv($ip, $raw_uri);
    // 如果开启了 AJAX 静态缓存统计补丁，优先写入 RAM 或 Linux /dev/shm 15 秒去重标记（0 wp_options 写入，0 Set-Cookie）
    if ((int)sba_get_option('enable_ajax_patch', 0) === 1) {
        $dedup_seed = $ip . '|' . substr((string)$raw_uri, 0, 500);
        if (sba_has_ram_cache()) {
            sba_ram_set('rh_' . md5($dedup_seed), 1, 15);
        } else {
            sba_shm_dedup_touch($dedup_seed, 15, false);
        }
    }
}

add_action('init', 'sba_security_and_stats_engine', 2);
function sba_security_and_stats_engine() {
    if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) return;

    $ip           = sba_get_ip();
    $is_trusted   = sba_is_ip_whitelisted($ip);
    $is_logged_in = is_user_logged_in();
    $is_ajax      = defined('DOING_AJAX') && DOING_AJAX;
    $raw_uri      = (string)($_SERVER['REQUEST_URI'] ?? '');
    $script_name  = (string)($_SERVER['SCRIPT_NAME'] ?? '');
    $method       = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $action       = isset($_REQUEST['action']) ? sanitize_key((string)$_REQUEST['action']) : '';

    $uri        = sba_normalize_uri($raw_uri);
    $uri_path   = (string)(parse_url($uri, PHP_URL_PATH) ?: $uri);
    $rest_route = isset($_GET['rest_route']) ? sba_normalize_uri((string)$_GET['rest_route']) : '';

    // 1. XML-RPC 防护（白名单与内网放行，RAM 计数避免 DB 写放大）
    if (!$is_trusted && (stripos($uri_path, 'xmlrpc.php') !== false || stripos($script_name, 'xmlrpc.php') !== false)) {
        $x_hash = md5($ip);
        if (sba_has_ram_cache()) {
            $attempts = sba_ram_incr('xf_' . $x_hash, HOUR_IN_SECONDS);
        } else {
            $fail_key = 'sba_xmlrpc_fail_' . $x_hash;
            $attempts = (int)get_transient($fail_key) + 1;
            set_transient($fail_key, $attempts, HOUR_IN_SECONDS);
        }
        if ($attempts >= 10) {
            sba_set_temp_block($ip, 900);
            sba_execute_block(__('XML-RPC 请求过多，IP 已被临时封锁', SBA_TEXT_DOMAIN));
        }
        $xml_body = sba_get_raw_post_data();
        if ($method === 'POST' && (
            stripos($xml_body, '<methodName>pingback.ping') !== false ||
            stripos($xml_body, '<methodName>system.multicall') !== false
        )) {
            sba_execute_block(__('XML-RPC 高危方法拦截', SBA_TEXT_DOMAIN));
        }
    }

    // 2. 登录与后台入口物理封锁（白名单免检；正确放行前台 AJAX / admin-post / 密码重置 / 恢复模式）
    $is_login_page = (
        stripos($uri_path, 'wp-login.php') !== false ||
        stripos($script_name, 'wp-login.php') !== false ||
        stripos($uri_path, 'wp-signup.php') !== false
    );

    if (!$is_trusted && sba_get_option('enable_login_lock', 1)) {
        if ($is_login_page) {
            if ($is_logged_in) {
                if ($action === 'logout' || $action === 'confirm_admin_email') {
                    return;
                }
                wp_redirect(admin_url());
                exit;
            }
            $allowed_login_actions = ['rp', 'resetpass', 'logout', 'postpass', 'checkemail', 'entered_recovery_mode'];
            if (!in_array($action, $allowed_login_actions, true)) {
                sba_execute_block(__('物理封锁：入口禁用', SBA_TEXT_DOMAIN));
            }
            // 对放行的 wp-login.php 操作执行参数合法性校验
            $qs = (string)($_SERVER['QUERY_STRING'] ?? '');
            if ($qs !== '' && !isset($_GET['reauth'])) {
                if (preg_match('/(?:^|&)(template|theme|paged|setup|gshst)(?:=|&|$)/i', $qs)) {
                    sba_execute_block(__('非法扫描参数拦截', SBA_TEXT_DOMAIN));
                }
                if (preg_match('/&[^=&]+(&|$)/', '&' . $qs)) {
                    sba_execute_block(__('异常 URL 参数', SBA_TEXT_DOMAIN));
                }
            }
            return;
        }

        $is_admin_post = (stripos($script_name, 'admin-post.php') !== false || stripos($uri_path, 'admin-post.php') !== false);
        if (is_admin() && !$is_logged_in) {
            // 放行携带合法 action 的前台 AJAX（包括 sba_ios_*、sba_heartbeat 及主题/插件公开 AJAX）与 admin-post
            if (($is_ajax || $is_admin_post) && $action !== '') {
                // 继续走基础恶意载荷检测（sba_ios_* 除外，以免密码特殊字符误判）
                if (strpos($action, 'sba_ios_') === 0 || $action === 'sba_heartbeat') {
                    return;
                }
            } else {
                sba_execute_block(__('物理封锁：未经授权', SBA_TEXT_DOMAIN));
            }
        }
    }

    // 3. 放行后台管理、注销与 SBA 自身公开 AJAX 的后续前台逻辑
    if (is_admin() && !$is_ajax) return;
    if ($action === 'logout') return;
    if ($is_ajax && (strpos($action, 'sba_ios_') === 0 || $action === 'sba_heartbeat')) return;

    // 4. 判定是否属于可统计的前台访问（先暂存标记，待全部 WAF/蜜罐/作者枚举/CC 校验放行后再真正记入 UV/PV 与访客轨迹）
    $is_rest_req  = (defined('REST_REQUEST') && REST_REQUEST) || strpos($uri_path, '/wp-json/') !== false || $rest_route !== '';
    $is_static    = sba_is_static_resource($uri_path);
    $should_track = (!$is_ajax && !$is_login_page && !$is_rest_req && !$is_static && !sba_is_internal_ip($ip));

    // 白名单访客（管理员 / 白名单用户 / 白名单 IP）直接放行并记录合法前台轨迹，跳过以下所有 WAF 与限流拦截
    if ($is_trusted) {
        if ($should_track) {
            sba_track_frontend_visit($ip, $raw_uri);
        }
        return;
    }

    // 5. 路径穿越与敏感文件探测（置于静态资源放行之前，按纯路径大小写不敏感匹配，彻底堵住 ?v=1 和大写绕过）
    if (preg_match('/(?:^|\/)\.\.(?:\/|$)|\\\\\.\.|\.\.\\\\/', $uri_path) || preg_match('/(?:^|\/)\.\.(?:\/|$)/', $uri)) {
        sba_execute_block(__('路径穿越攻击 (Directory Traversal)', SBA_TEXT_DOMAIN));
    }

    $sensitive_patterns = [
        '/\.sql$/i'                                             => __('探测敏感文件: SQL', SBA_TEXT_DOMAIN),
        '/\.log$/i'                                             => __('探测敏感文件: LOG', SBA_TEXT_DOMAIN),
        '/\.bak$/i'                                             => __('探测敏感文件: BAK', SBA_TEXT_DOMAIN),
        '/\.env$/i'                                             => __('探测敏感文件: ENV', SBA_TEXT_DOMAIN),
        '/\.env\.(local|example|production|dev|staging)$/i'     => __('环境配置备份', SBA_TEXT_DOMAIN),
        '/\/\.git(?:\/|$)/i'                                    => __('探测敏感文件: GIT', SBA_TEXT_DOMAIN),
        '/\/\.svn(?:\/|$)/i'                                    => __('探测敏感文件: SVN', SBA_TEXT_DOMAIN),
        '/\/\.ssh(?:\/|$)/i'                                    => __('探测敏感文件: SSH', SBA_TEXT_DOMAIN),
        '/\/\.aws(?:\/|$)/i'                                    => __('探测敏感文件: AWS 凭证', SBA_TEXT_DOMAIN),
        '/\/\.kube(?:\/|$)/i'                                   => __('探测敏感文件: K8s 配置', SBA_TEXT_DOMAIN),
        '/\/\.DS_Store$/i'                                      => __('探测敏感文件: DS_Store', SBA_TEXT_DOMAIN),
        '/\/\.user\.ini$/i'                                     => __('探测敏感文件: user.ini', SBA_TEXT_DOMAIN),
        '/\/web\.config$/i'                                     => __('探测敏感文件: web.config', SBA_TEXT_DOMAIN),
        '/\/sftp-config\.json$/i'                               => __('探测敏感文件: SFTP 配置', SBA_TEXT_DOMAIN),
        '/\/id_rsa(?:\.pub)?$/i'                                => __('探测敏感文件: SSH 私钥', SBA_TEXT_DOMAIN),
        '/\/vendor\/phpunit\//i'                                => __('框架漏洞扫描: PHPUnit', SBA_TEXT_DOMAIN),
        '/\/actuator(?:\/|$)/i'                                 => __('框架漏洞扫描: Actuator', SBA_TEXT_DOMAIN),
        '/\/wlwmanifest\.xml$/i'                                => __('探测敏感文件: WLWManifest', SBA_TEXT_DOMAIN),
        '/\/readme\.html$/i'                                    => __('探测敏感文件: README', SBA_TEXT_DOMAIN),
        '/\/license\.txt$/i'                                    => __('探测敏感文件: LICENSE', SBA_TEXT_DOMAIN),
        '/wp-config\.php/i'                                     => __('探测敏感文件: CONFIG', SBA_TEXT_DOMAIN),
        '/wp-config\.(bak|old|orig|txt|save)/i'                 => __('探测敏感文件: CONFIG 备份', SBA_TEXT_DOMAIN),
        '/phpinfo\.php/i'                                       => __('探测敏感文件: PHPINFO', SBA_TEXT_DOMAIN),
        '/\/\.htaccess$/i'                                      => __('探测敏感文件: HTACCESS', SBA_TEXT_DOMAIN),
        '/\/\.htpasswd$/i'                                      => __('探测敏感文件: HTPASSWD', SBA_TEXT_DOMAIN),
        '/\.ini$/i'                                             => __('探测敏感文件: INI', SBA_TEXT_DOMAIN),
        '/\/wp-mail\.php$/i'                                    => __('探测敏感文件: MAIL', SBA_TEXT_DOMAIN),
        '/\/wp-links-opml\.php$/i'                              => __('探测敏感文件: OPML', SBA_TEXT_DOMAIN),
        '/\/wp-admin\/install\.php$/i'                          => __('非法路径探测: /wp-admin/install.php', SBA_TEXT_DOMAIN),
        '/\.bgbk$/i'                                            => __('备份文件 (.bgbk)', SBA_TEXT_DOMAIN),
        '/\.(db|sqlite|sqlite3)$/i'                             => __('数据库文件', SBA_TEXT_DOMAIN),
        '/\/docker-compose\.ya?ml$/i'                           => __('Docker Compose 配置', SBA_TEXT_DOMAIN),
        '/\/Dockerfile$/i'                                      => __('Dockerfile', SBA_TEXT_DOMAIN),
        '/\/\.(idea|vscode)(?:\/|$)/i'                          => __('IDE 配置目录', SBA_TEXT_DOMAIN),
        '/\/(package\.json|package-lock\.json|composer\.json|composer\.lock|node_modules\/)/i' => __('项目配置文件探测', SBA_TEXT_DOMAIN),
        '/\/wp-content\/debug\.log$/i'                          => __('WordPress 调试日志', SBA_TEXT_DOMAIN),
        '/\.(swp|swo|old|orig)$/i'                              => __('编辑器临时文件', SBA_TEXT_DOMAIN),
        '/\.(bak\d+|backup)$/i'                                 => __('自动备份文件', SBA_TEXT_DOMAIN),
    ];
    foreach ($sensitive_patterns as $pattern => $msg) {
        if (preg_match($pattern, $uri_path)) {
            sba_execute_block($msg);
        }
    }

    // 压缩包探测拦截：仅放行 /wp-content/uploads/ 下的合法附件下载，拦截根目录及备份类压缩包探测
    if (preg_match('/\.(zip|tar\.gz|tgz|7z|rar|sql\.gz|gz)$/i', $uri_path) && stripos($uri_path, '/wp-content/uploads/') === false) {
        sba_execute_block(__('压缩包文件', SBA_TEXT_DOMAIN));
    }

    // 自定义追加非法路径探测
    $evil_paths = sba_parse_list(sba_get_option('evil_paths', ''));
    foreach ($evil_paths as $p) {
        if (stripos($uri, $p) !== false) {
            sba_execute_block(sprintf(__('非法路径探测: %s', SBA_TEXT_DOMAIN), $p));
        }
    }

    // 静态资源（图片/CSS/JS/字体等）只做恶意载荷检查后直接放行
    if ($is_static) {
        if (sba_scan_malicious_payload()) {
            sba_execute_block(__('恶意载荷注入（静态资源）', SBA_TEXT_DOMAIN));
        }
        return;
    }

    $ua = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
    $is_bot = sba_is_search_engine();

    // 6. 隐藏蜜罐陷阱
    foreach ($_GET as $key => $val) {
        if (strpos((string)$key, 'sba_trap_') === 0) {
            if ($is_bot) {
                status_header(404);
                exit;
            }
            sba_execute_block(__('触碰隐藏蜜罐陷阱', SBA_TEXT_DOMAIN));
        }
    }

    // 7. 自动化扫描器 UA 拦截
    static $bad_ua = ['sqlmap', 'nmap', 'dirbuster', 'nikto', 'zgrab', 'python-requests', 'go-http-client', 'java/', 'curl/', 'wget', 'masscan', 'nuclei', 'acunetix'];
    if (!$is_bot && $ua !== '') {
        foreach ($bad_ua as $b) {
            if (stripos($ua, $b) !== false) {
                sba_execute_block(sprintf(__('自动化扫描: %s', SBA_TEXT_DOMAIN), $b));
            }
        }
    }

    // 8. 恶意载荷深度检测（已登录非管理用户编辑内容时跳过 POST 误杀，仅查匿名访客及 GET）
    if (!$is_logged_in && sba_scan_malicious_payload()) {
        sba_execute_block(__('恶意载荷注入（命令/SQL/XSS/文件包含）', SBA_TEXT_DOMAIN));
    }

    // 9. 未登录访客的数据探测拦截（放行 Let's Encrypt /.well-known/acme-challenge/ 等合法证书验证）
    if (!$is_logged_in && !$is_bot) {
        $qs_enum = (string)($_SERVER['QUERY_STRING'] ?? '');
        $combined_route = $uri . $rest_route;
        $has_author_param = isset($_GET['author']) || stripos($qs_enum, 'author=') !== false;
        $is_human_author_click = $has_author_param && sba_has_valid_cookie();

        if (!$is_human_author_click && $has_author_param) {
            sba_execute_block(__('数据探测: 作者枚举', SBA_TEXT_DOMAIN));
        }

        if (sba_get_option('enable_rest_lock', 1) && !sba_is_rest_route_whitelisted($rest_route ?: preg_replace('#^.*/wp-json#i', '', $uri_path))) {
            if (preg_match('#/wp/v2/(users|posts|pages|comments|media|types|taxonomies|statuses|settings|themes|plugins|blocks|block-types|block-renderer|search|categories|tags|font-families|font-faces)(?:/|$|\?)#i', $combined_route)) {
                sba_execute_block(__('数据探测: 敏感信息/内容抓取', SBA_TEXT_DOMAIN));
            }
        }

        if (preg_match('/filter\[author\]\s*=/i', $qs_enum)) sba_execute_block(__('探测: filter注入', SBA_TEXT_DOMAIN));
        if (preg_match('/filter\[orderby\]\s*=/i', $qs_enum)) sba_execute_block(__('探测: orderby注入', SBA_TEXT_DOMAIN));
        if (isset($_GET['context']) && $_GET['context'] === 'edit') sba_execute_block(__('REST限制: 非法上下文', SBA_TEXT_DOMAIN));
        if (isset($_GET['per_page']) && (int)$_GET['per_page'] > 50) sba_execute_block(__('REST限制: 分页超限', SBA_TEXT_DOMAIN));
        if (isset($_GET['offset']) && (int)$_GET['offset'] > 200) sba_execute_block(__('REST限制: 偏移超限', SBA_TEXT_DOMAIN));
        if (stripos($combined_route, '/oembed/1.0/proxy') !== false) sba_execute_block(__('SSRF探测: OEmbed代理', SBA_TEXT_DOMAIN));

        // 仅拦截 /.well-known 下的 PHP 后门探测，避免破坏 SSL 证书自动续期
        if (preg_match('#/\.well-known/.*\.php$#i', $uri_path)) {
            sba_execute_block(__('扫描: .well-known PHP', SBA_TEXT_DOMAIN));
        }

        if (sba_get_option('enable_rest_lock', 1)) {
            $scan_patterns = [
                '/wp-json/yoast'       => 'yoast',
                '/wp-json/acf'         => 'acf',
                '/wp-json/tribe'       => 'tribe',
                '/wp-json/woocommerce' => 'woo',
            ];
            foreach ($scan_patterns as $p => $label) {
                $ns = substr($p, strlen('/wp-json'));
                if (!sba_is_rest_route_whitelisted($ns) && stripos($combined_route, $p) !== false) {
                    sba_execute_block(sprintf(__('扫描: %s', SBA_TEXT_DOMAIN), $label));
                }
            }
        }
    }

    // 10. CC 速率限制（固定窗口，修复通过 ?feed=1 / ?oembed=1 绕过 5 倍限流及空正则警告）
    $limit = (int)sba_get_option('auto_block_limit', 0);
    if ($limit > 0 && !$is_logged_in && !$is_bot && !$is_ajax && !sba_is_internal_ip($ip)) {
        $is_browser = (bool)preg_match('/Mozilla\/|Chrome\/|Firefox\/|Safari\/|Edg\/|Edge\/|Opera\/|OPR\//i', $ua);
        $scraper_paths = trim((string)sba_get_option('scraper_paths', ''));
        $cur_limit = $limit;

        if ($scraper_paths !== '') {
            $safe_pattern = '/' . str_replace('/', '\/', $scraper_paths) . '/i';
            if (@preg_match($safe_pattern, $uri) === 1) {
                $cur_limit = max(5, (int)floor($limit / 3));
            }
        }

        $cookie_check_on = (int)sba_get_option('enable_cookie_check', 1) === 1;
        if ($cookie_check_on && !sba_has_valid_cookie() && !$is_browser) {
            $cur_limit = max(5, (int)floor($cur_limit / 2));
        }

        if (sba_check_rate_limit($ip, $cur_limit)) {
            sba_execute_block(__('访问速率异常', SBA_TEXT_DOMAIN));
        }

        // 开启全站静态缓存模式（AJAX 异步统计）时不在 HTML 响应头下发 Set-Cookie（避免击穿 Nginx/CF 页面缓存），改由异步心跳下发
        if ($cookie_check_on && !sba_has_valid_cookie() && $method === 'GET' && (int)sba_get_option('enable_ajax_patch', 0) !== 1) {
            sba_set_human_cookie();
        }
    }

    // 11. 仅记录通过全部安全拦截校验的合法前台访问，彻底杜绝被拦下的恶意探测/蜜罐/作者枚举请求虚增 UV/PV 与污染访客轨迹
    if ($should_track && !defined('SBA_BLOCK_TRIGGERED')) {
        sba_track_frontend_visit($ip, $raw_uri);
    }
}

// 保护未登录访问作者归档页不暴露用户名（使用 302 避免浏览器永久缓存，并放行已登录管理员）
add_action('template_redirect', function () {
    if (!is_user_logged_in() && !sba_is_ip_whitelisted() && (is_author() || isset($_GET['author']))) {
        wp_redirect(home_url('/'), 302);
        exit;
    }
});

// 注销后安全跳转首页（使用 WordPress 标准 logout_redirect 过滤器，不破坏其他插件的 wp_logout 钩子）
add_filter('logout_redirect', function ($redirect_to, $requested_redirect_to, $user) {
    if (empty($redirect_to) || strpos($redirect_to, 'wp-login.php') !== false) {
        return home_url('/');
    }
    return $redirect_to;
}, 10, 3);

// 若配置了自定义前台登录页，统一替换 WordPress 站内登录引导链接（避免密码重置完成页跳到被封锁的 wp-login.php）
add_filter('login_url', function ($login_url, $redirect, $force_reauth) {
    $custom = trim((string)sba_get_option('custom_login_url', ''));
    if ($custom === '' || is_admin()) return $login_url;
    if (!empty($redirect)) {
        return add_query_arg('redirect_to', rawurlencode($redirect), $custom);
    }
    return $custom;
}, 10, 3);

// ==================== AJAX 异步统计补丁（全面适配全站静态 HTML 缓存） ====================
add_action('wp_footer', 'sba_heartbeat_script', 99);
function sba_heartbeat_script() {
    if (is_admin() || (int)sba_get_option('enable_ajax_patch', 0) !== 1) return;
    $ajax_url = admin_url('admin-ajax.php');
    ?>
    <script id="sba-ajax-patch">
    (function() {
        setTimeout(function() {
            var pageUrl = window.location.pathname + window.location.search;
            var body = 'action=sba_heartbeat&page_url=' + encodeURIComponent(pageUrl);
            var url = <?php echo wp_json_encode($ajax_url); ?>;
            if (navigator.sendBeacon) {
                var blob = new Blob([body], { type: 'application/x-www-form-urlencoded' });
                navigator.sendBeacon(url, blob);
            } else {
                var xhr = new XMLHttpRequest();
                xhr.open('POST', url, true);
                xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
                xhr.send(body);
            }
        }, 1500);
    })();
    </script>
    <?php
}

add_action('wp_ajax_sba_heartbeat', 'sba_ajax_heartbeat');
add_action('wp_ajax_nopriv_sba_heartbeat', 'sba_ajax_heartbeat');
function sba_ajax_heartbeat() {
    if ((int)sba_get_option('enable_ajax_patch', 0) !== 1) {
        wp_send_json_error('Disabled', 403);
    }
    // 校验同源 Referer，防止跨域伪造刷统计
    $referer = (string)($_SERVER['HTTP_REFERER'] ?? '');
    $site_host = strtolower((string)parse_url(home_url(), PHP_URL_HOST));
    $ref_host  = strtolower((string)parse_url($referer, PHP_URL_HOST));
    if ($ref_host === '' || $ref_host !== $site_host) {
        wp_send_json_error('Invalid origin', 403);
    }

    $ip = sba_get_ip();
    if (sba_is_internal_ip($ip) || sba_is_search_engine()) {
        wp_send_json_success(['skipped' => true]);
    }

    $page_url = isset($_POST['page_url']) ? trim((string)wp_unslash($_POST['page_url'])) : '/';
    if ($page_url === '' || $page_url[0] !== '/') {
        $page_url = '/';
    }
    $page_url = substr($page_url, 0, 500);

    // 静态缓存模式下由 admin-ajax.php 安全补发真人验证 Cookie，既保证页面 100% 缓存命中，又不影响正常访客放行
    if ((int)sba_get_option('enable_cookie_check', 1) === 1 && !sba_has_valid_cookie()) {
        sba_set_human_cookie();
    }

    // 15 秒去重（三级无损去重：RAM 缓存 -> Linux /dev/shm -> 唯一索引点查 dis_stats，绝不污染 wp_options 且零重复记 PV）
    $dedup_seed = $ip . '|' . $page_url;
    if (sba_has_ram_cache()) {
        if (!sba_ram_add('rh_' . md5($dedup_seed), 1, 15)) {
            wp_send_json_success(['dedup' => true]);
        }
    } else {
        $shm_added = sba_shm_dedup_touch($dedup_seed, 15, true);
        if ($shm_added === false) {
            wp_send_json_success(['dedup' => true]);
        } elseif ($shm_added === null) {
            global $wpdb;
            $last_visit = $wpdb->get_var($wpdb->prepare(
                "SELECT last_visit FROM {$wpdb->prefix}dis_stats WHERE ip = %s AND visit_date = %s AND url = %s LIMIT 1",
                $ip,
                current_time('Y-m-d'),
                $page_url
            ));
            if ($last_visit && (time() - sba_mysql_to_ts($last_visit)) < 15) {
                wp_send_json_success(['dedup' => true]);
            }
        }
    }

    // 轻量频率限制，防止单 IP 恶意高频刷心跳接口
    if (sba_check_rate_limit($ip . '_hb', 120)) {
        wp_send_json_error('Rate limited', 429);
    }

    sba_inc_pv($ip, $page_url);
    wp_send_json_success(['tracked' => true]);
}

// ==================== 登录防护（仅作用于非 iOS 面板登录路径，避免与 iOS 登录面板冲突） ====================
add_action('wp_login_failed', 'sba_limit_login_trigger');
add_filter('wp_login_errors', 'sba_limit_login_check_only', 10, 2);

function sba_limit_login_trigger() {
    // iOS 登录面板已内置独立防爆破计数与 JSON 提示，避免此处 wp_die 破坏 AJAX 响应
    if (defined('SBA_IOS_LOGIN_IN_PROGRESS') && SBA_IOS_LOGIN_IN_PROGRESS) return;
    $ip = sba_get_ip();
    if (sba_is_ip_whitelisted($ip)) return;

    $hash = md5($ip);
    if (sba_has_ram_cache()) {
        $attempts = sba_ram_incr('lf_' . $hash, HOUR_IN_SECONDS);
    } else {
        $key = 'sba_login_fail_' . $hash;
        $attempts = (int)get_transient($key) + 1;
        set_transient($key, $attempts, HOUR_IN_SECONDS);
    }
    if ($attempts >= 5) {
        sba_set_temp_block($ip, 900);
        sba_execute_block(__('登录失败次数过多 (暴力破解防护)', SBA_TEXT_DOMAIN));
    }
}

function sba_limit_login_check_only($errors, $redirect_to) {
    $ip = sba_get_ip();
    if (!sba_is_ip_whitelisted($ip) && sba_is_temp_blocked($ip)) {
        sba_execute_block(__('您的 IP 处于临时封禁期，请 15 分钟后再试。', SBA_TEXT_DOMAIN));
    }
    return $errors;
}

// ==================== IP 归属地查询引擎（智能低内存 VectorIndex 模式 + 缓存版本控制） ====================
if (!class_exists('SBA_Fallback_XdbSearcher')) {
    class SBA_Fallback_XdbSearcher {
        const HeaderInfoLength = 256;
        const VectorIndexRows  = 256;
        const VectorIndexCols  = 256;
        const VectorIndexSize  = 8;
        const SegmentIndexSize = 14;
        private $buffer = '';
        private $vectorIndex = '';

        public static function loadContentFromFile($path) {
            $data = @file_get_contents($path);
            return ($data !== false && strlen($data) > self::HeaderInfoLength + self::VectorIndexRows * self::VectorIndexCols * self::VectorIndexSize) ? $data : null;
        }

        public static function newWithBuffer($cBuff) {
            $self = new self();
            $self->buffer = $cBuff;
            $self->vectorIndex = substr($cBuff, self::HeaderInfoLength, self::VectorIndexRows * self::VectorIndexCols * self::VectorIndexSize);
            return $self;
        }

        public function search($ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) return null;
            $long = ip2long($ip);
            if ($long === false) return null;
            $ipNum = (float)sprintf('%u', $long);
            $il0 = ((int)($long >> 24)) & 0xFF;
            $il1 = ((int)($long >> 16)) & 0xFF;
            $idx = $il0 * self::VectorIndexCols * self::VectorIndexSize + $il1 * self::VectorIndexSize;
            $sUnpack = @unpack('V', substr($this->vectorIndex, $idx, 4));
            $eUnpack = @unpack('V', substr($this->vectorIndex, $idx + 4, 4));
            if (!$sUnpack || !$eUnpack) return null;
            $sPtr = (int)$sUnpack[1];
            $ePtr = (int)$eUnpack[1];
            if ($sPtr === 0 || $ePtr === 0 || $ePtr < $sPtr) return null;

            $l = 0;
            $h = intdiv($ePtr - $sPtr, self::SegmentIndexSize);
            $bufLen = strlen($this->buffer);
            while ($l <= $h) {
                $m = ($l + $h) >> 1;
                $p = $sPtr + $m * self::SegmentIndexSize;
                if ($p + self::SegmentIndexSize > $bufLen) return null;
                $startUnpack = @unpack('V', substr($this->buffer, $p, 4));
                if (!$startUnpack) return null;
                $startIp = (float)sprintf('%u', $startUnpack[1]);
                if ($ipNum < $startIp) {
                    $h = $m - 1;
                } else {
                    $endUnpack = @unpack('V', substr($this->buffer, $p + 4, 4));
                    if (!$endUnpack) return null;
                    $endIp = (float)sprintf('%u', $endUnpack[1]);
                    if ($ipNum > $endIp) {
                        $l = $m + 1;
                    } else {
                        $lenUnpack = @unpack('v', substr($this->buffer, $p + 8, 2));
                        $ptrUnpack = @unpack('V', substr($this->buffer, $p + 10, 4));
                        if (!$lenUnpack || !$ptrUnpack) return null;
                        $dataLen = (int)$lenUnpack[1];
                        $dataPtr = (int)$ptrUnpack[1];
                        if ($dataLen <= 0 || $dataPtr + $dataLen > $bufLen) return null;
                        return substr($this->buffer, $dataPtr, $dataLen);
                    }
                }
            }
            return null;
        }
    }
}

class SBA_IP_Searcher {
    private static $instance = null;
    private $searcher_v4 = null;
    private $searcher_v6 = null;
    private $loaded_v4 = false;
    private $loaded_v6 = false;
    private static $cache = [];

    public static function get_instance() {
        if (self::$instance === null) self::$instance = new self();
        return self::$instance;
    }

    private function __construct() {}

    public function __destruct() {
        if ($this->searcher_v4 && method_exists($this->searcher_v4, 'close')) {
            @$this->searcher_v4->close();
        }
        if ($this->searcher_v6 && method_exists($this->searcher_v6, 'close')) {
            @$this->searcher_v6->close();
        }
    }

    private function load_v4() {
        if ($this->loaded_v4) return;
        $this->loaded_v4 = true;
        if (!file_exists(SBA_IP_V4_FILE)) return;
        $fsize = @filesize(SBA_IP_V4_FILE);
        if (!$fsize || $fsize <= 256) return;

        try {
            if (SBA_USE_OFFICIAL) {
                // 小于 20MB 整库进内存，大于 20MB 自动使用 512KB VectorIndex 避免 OOM
                if ($fsize <= 20 * 1024 * 1024) {
                    $content = \ip2region\xdb\Util::loadContentFromFile(SBA_IP_V4_FILE);
                    if ($content) $this->searcher_v4 = \ip2region\xdb\Searcher::newWithBuffer(\ip2region\xdb\IPv4::default(), $content);
                } else {
                    $vIndex = \ip2region\xdb\Util::loadVectorIndexFromFile(SBA_IP_V4_FILE);
                    if ($vIndex) $this->searcher_v4 = \ip2region\xdb\Searcher::newWithVectorIndex(\ip2region\xdb\IPv4::default(), SBA_IP_V4_FILE, $vIndex);
                }
            } else {
                $content = SBA_Fallback_XdbSearcher::loadContentFromFile(SBA_IP_V4_FILE);
                if ($content) $this->searcher_v4 = SBA_Fallback_XdbSearcher::newWithBuffer($content);
            }
        } catch (\Throwable $e) {
            error_log('SBA IPv4 xdb 加载失败: ' . $e->getMessage());
        }
    }

    private function load_v6() {
        if ($this->loaded_v6) return;
        $this->loaded_v6 = true;
        if (!SBA_USE_OFFICIAL || !file_exists(SBA_IP_V6_FILE)) return;
        $fsize = @filesize(SBA_IP_V6_FILE);
        if (!$fsize || $fsize <= 256) return;

        try {
            if ($fsize <= 20 * 1024 * 1024) {
                $content = \ip2region\xdb\Util::loadContentFromFile(SBA_IP_V6_FILE);
                if ($content) $this->searcher_v6 = \ip2region\xdb\Searcher::newWithBuffer(\ip2region\xdb\IPv6::default(), $content);
            } else {
                $vIndex = \ip2region\xdb\Util::loadVectorIndexFromFile(SBA_IP_V6_FILE);
                if ($vIndex) $this->searcher_v6 = \ip2region\xdb\Searcher::newWithVectorIndex(\ip2region\xdb\IPv6::default(), SBA_IP_V6_FILE, $vIndex);
            }
        } catch (\Throwable $e) {
            error_log('SBA IPv6 xdb 加载失败: ' . $e->getMessage());
        }
    }

    public function search($ip) {
        $ip = trim((string)$ip);
        if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return __('未知', SBA_TEXT_DOMAIN);
        }
        if (sba_is_internal_ip($ip)) {
            return __('内网 / Docker 本地', SBA_TEXT_DOMAIN);
        }
        if (isset(self::$cache[$ip])) return self::$cache[$ip];

        static $ver = null;
        if ($ver === null) $ver = (int)get_option('sba_geo_cache_ver', 1);
        $ram_key = 'geo_' . $ver . '_' . md5($ip);
        // 仅走高速内存缓存，绝不把 IP 归属地写入 wp_options 造成数万行垃圾数据（本地 xdb 仅需 0.05ms）
        if (sba_has_ram_cache()) {
            $cached = sba_ram_get($ram_key, $found);
            if ($found && is_string($cached)) {
                return self::$cache[$ip] = $cached;
            }
        }

        $result = __('未知', SBA_TEXT_DOMAIN);
        $can_cache = false;

        try {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $this->load_v4();
                if ($this->searcher_v4) {
                    $can_cache = true;
                    $region = $this->searcher_v4->search($ip);
                    if ($region) {
                        $parts = array_values(array_unique(array_filter(explode('|', $region), static function ($v) {
                            return $v !== '' && $v !== '0';
                        })));
                        if (!empty($parts)) $result = implode('·', $parts);
                    }
                }
            } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $this->load_v6();
                if ($this->searcher_v6) {
                    $can_cache = true;
                    $region = $this->searcher_v6->search($ip);
                    if ($region) {
                        $parts = array_values(array_unique(array_filter(explode('|', $region), static function ($v) {
                            return $v !== '' && $v !== '0';
                        })));
                        if (!empty($parts)) $result = implode('·', $parts);
                    }
                }
            }
        } catch (\Throwable $e) {
            error_log("SBA IP 查询异常 ($ip): " . $e->getMessage());
        }

        self::$cache[$ip] = $result;
        if ($can_cache && sba_has_ram_cache()) {
            sba_ram_set($ram_key, $result, DAY_IN_SECONDS);
        }
        return $result;
    }
}

// ==================== 管理后台 AJAX 接口（统一权限 + Nonce CSRF 校验） ====================
function sba_verify_admin_ajax() {
    if (!current_user_can('manage_options')) {
        wp_send_json_error(__('权限不足', SBA_TEXT_DOMAIN), 403);
    }
    if (!check_ajax_referer('sba_admin_action', '_ajax_nonce', false)) {
        wp_send_json_error(__('安全校验失败，请刷新页面后重试', SBA_TEXT_DOMAIN), 403);
    }
}

add_action('wp_ajax_sba_get_geo', 'sba_ajax_get_geo');
function sba_ajax_get_geo() {
    sba_verify_admin_ajax();
    $ips = isset($_POST['ips']) ? (array)wp_unslash($_POST['ips']) : [];
    $ips = array_slice($ips, 0, 100);
    $searcher = SBA_IP_Searcher::get_instance();
    $results = [];
    foreach ($ips as $ip) {
        $clean = sba_extract_clean_ip($ip);
        if ($clean !== '') {
            $results[$clean] = $searcher->search($clean);
        }
    }
    wp_send_json_success($results);
}

add_action('wp_ajax_sba_load_tracks', 'sba_ajax_load_tracks');
function sba_ajax_load_tracks() {
    sba_verify_admin_ajax();
    global $wpdb;
    $p = max(1, (int)($_POST['page'] ?? 1));
    $per = 15;
    $off = ($p - 1) * $per;

    $today = current_time('Y-m-d');
    $req_date = isset($_POST['date']) ? sanitize_text_field((string)wp_unslash($_POST['date'])) : '';
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $req_date)) {
        $req_date = $today;
    }
    $search = isset($_POST['search']) ? trim(sanitize_text_field((string)wp_unslash($_POST['search']))) : '';

    // 仅在第 1 页且查看今日数据时节流刷盘，避免翻页/搜索频繁触发全量刷库
    if ($p === 1 && $req_date === $today && (!sba_has_ram_cache() || sba_ram_add('trk_ajax_flushed', 1, 5))) {
        if (sba_acquire_flush_lock($today)) {
            try {
                sba_flush_all_buffers($today);
            } finally {
                sba_release_flush_lock($today);
            }
        }
    }

    if ($search !== '') {
        $like = '%' . $wpdb->esc_like($search) . '%';
        $total = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s AND (ip LIKE %s OR url LIKE %s)",
            $req_date,
            $like,
            $like
        ));
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip, url, pv, last_visit FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s AND (ip LIKE %s OR url LIKE %s) ORDER BY last_visit DESC LIMIT %d, %d",
            $req_date,
            $like,
            $like,
            $off,
            $per
        ));
    } else {
        $total = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s",
            $req_date
        ));
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip, url, pv, last_visit FROM {$wpdb->prefix}dis_stats WHERE visit_date = %s ORDER BY last_visit DESC LIMIT %d, %d",
            $req_date,
            $off,
            $per
        ));
    }

    $searcher = SBA_IP_Searcher::get_instance();
    $html = '';
    if (!empty($rows)) {
        foreach ($rows as $r) {
            $geo = $searcher->search($r->ip);
            $time_str = strlen((string)$r->last_visit) >= 16 ? substr((string)$r->last_visit, 11, 5) : (string)$r->last_visit;
            $html .= '<tr>'
                . '<td data-label="' . esc_attr__('时间', SBA_TEXT_DOMAIN) . '" class="sba-td-nowrap">' . esc_html($time_str) . '</td>'
                . '<td data-label="' . esc_attr__('IP', SBA_TEXT_DOMAIN) . '" class="sba-td-ip"><code class="sba-ip-code">' . esc_html($r->ip) . '</code></td>'
                . '<td data-label="' . esc_attr__('归属地', SBA_TEXT_DOMAIN) . '"><small>' . esc_html($geo) . '</small></td>'
                . '<td data-label="' . esc_attr__('访问路径', SBA_TEXT_DOMAIN) . '"><div class="sba-cell-wrap" title="' . esc_attr($r->url) . '"><small>' . esc_html($r->url) . '</small></div></td>'
                . '<td data-label="' . esc_attr__('PV', SBA_TEXT_DOMAIN) . '" class="sba-td-nowrap"><b>' . (int)$r->pv . '</b></td>'
                . '</tr>';
        }
    } else {
        $html = '<tr class="sba-empty-row"><td colspan="5" style="text-align:center;color:#777;">' . esc_html__('该条件下暂无访客轨迹记录', SBA_TEXT_DOMAIN) . '</td></tr>';
    }

    wp_send_json_success([
        'html'  => $html,
        'pages' => max(1, (int)ceil($total / $per)),
        'total' => $total,
        'date'  => $req_date,
    ]);
}

add_action('wp_ajax_sba_load_blocked_logs', 'sba_ajax_load_blocked_logs');
function sba_ajax_load_blocked_logs() {
    sba_verify_admin_ajax();
    global $wpdb;
    $p = max(1, (int)($_POST['page'] ?? 1));
    $per = 15;
    $off = ($p - 1) * $per;

    $today = current_time('Y-m-d');
    $req_date = isset($_POST['date']) ? sanitize_text_field((string)wp_unslash($_POST['date'])) : '';
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $req_date)) {
        $req_date = $today;
    }
    $search = isset($_POST['search']) ? trim(sanitize_text_field((string)wp_unslash($_POST['search']))) : '';

    if ($p === 1 && $req_date === $today && sba_has_ram_cache() && sba_ram_add('blk_ajax_flushed', 1, 5)) {
        sba_flush_block_buffers();
    }

    $start_dt = $req_date . ' 00:00:00';
    $end_dt   = sba_next_day($req_date) . ' 00:00:00';

    if ($search !== '') {
        $like = '%' . $wpdb->esc_like($search) . '%';
        $total = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}sba_blocked_log WHERE block_time >= %s AND block_time < %s AND (ip LIKE %s OR reason LIKE %s OR target_url LIKE %s)",
            $start_dt,
            $end_dt,
            $like,
            $like,
            $like
        ));
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip, reason, target_url, block_time FROM {$wpdb->prefix}sba_blocked_log WHERE block_time >= %s AND block_time < %s AND (ip LIKE %s OR reason LIKE %s OR target_url LIKE %s) ORDER BY block_time DESC LIMIT %d, %d",
            $start_dt,
            $end_dt,
            $like,
            $like,
            $like,
            $off,
            $per
        ));
    } else {
        $total = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}sba_blocked_log WHERE block_time >= %s AND block_time < %s",
            $start_dt,
            $end_dt
        ));
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip, reason, target_url, block_time FROM {$wpdb->prefix}sba_blocked_log WHERE block_time >= %s AND block_time < %s ORDER BY block_time DESC LIMIT %d, %d",
            $start_dt,
            $end_dt,
            $off,
            $per
        ));
    }

    $searcher = SBA_IP_Searcher::get_instance();
    $compiled_ban = sba_get_compiled_banlist();
    $trust_internal = (int)sba_get_option('trust_internal_ip', 1) === 1;

    $html = '';
    if (!empty($rows)) {
        foreach ($rows as $b) {
            $geo = $searcher->search($b->ip);
            $time_str = strlen((string)$b->block_time) >= 16 ? substr((string)$b->block_time, 5, 11) : (string)$b->block_time;
            $is_cf = sba_is_cf_official_ip($b->ip);
            $is_internal = sba_is_internal_ip($b->ip);
            $is_wl = sba_is_ip_in_whitelist($b->ip);
            $is_banned = !$is_cf && !($trust_internal && $is_internal) && sba_ip_matches_compiled($b->ip, $compiled_ban);

            $cf_tag = $is_cf ? ' <span class="sba-badge sba-badge-info">Cloudflare</span>' : ($is_internal ? ' <span class="sba-badge sba-badge-info">' . esc_html__('内网/Docker', SBA_TEXT_DOMAIN) . '</span>' : '');
            if ($is_cf) {
                $btn_html = '<span class="sba-badge sba-badge-info">' . esc_html__('CF 审计放行', SBA_TEXT_DOMAIN) . '</span>';
            } elseif ($trust_internal && $is_internal) {
                $btn_html = '<span class="sba-badge sba-badge-info">' . esc_html__('内网保护', SBA_TEXT_DOMAIN) . '</span>';
            } elseif ($is_wl) {
                $btn_html = '<span class="sba-badge sba-badge-ok">' . esc_html__('已加白', SBA_TEXT_DOMAIN) . '</span>';
            } elseif ($is_banned) {
                $btn_html = '<span class="sba-badge sba-badge-danger">' . esc_html__('已封禁', SBA_TEXT_DOMAIN) . '</span>';
            } else {
                $btn_html = '<div class="sba-op-group">'
                    . '<button type="button" class="button button-small sba-quick-ban-btn" data-ip="' . esc_attr($b->ip) . '">' . esc_html__('封禁', SBA_TEXT_DOMAIN) . '</button>'
                    . '<button type="button" class="button button-small sba-quick-wl-btn" data-ip="' . esc_attr($b->ip) . '">' . esc_html__('加白', SBA_TEXT_DOMAIN) . '</button>'
                    . '</div>';
            }

            $html .= '<tr>'
                . '<td data-label="' . esc_attr__('时间', SBA_TEXT_DOMAIN) . '" class="sba-td-nowrap">' . esc_html($time_str) . '</td>'
                . '<td data-label="' . esc_attr__('拦截 IP', SBA_TEXT_DOMAIN) . '" class="sba-td-ip"><code class="sba-ip-code sba-ip-filter-link" data-ip="' . esc_attr($b->ip) . '" title="' . esc_attr__('点击按此 IP 筛选', SBA_TEXT_DOMAIN) . '">' . esc_html($b->ip) . '</code>' . $cf_tag . '<div class="sba-sub-geo">' . esc_html($geo) . '</div></td>'
                . '<td data-label="' . esc_attr__('原因与目标', SBA_TEXT_DOMAIN) . '"><div class="sba-cell-wrap" style="color:#d63638;" title="' . esc_attr($b->reason . ' | ' . $b->target_url) . '">' . esc_html($b->reason) . ' ⚡ ' . esc_html($b->target_url) . '</div></td>'
                . '<td data-label="' . esc_attr__('操作', SBA_TEXT_DOMAIN) . '" class="sba-td-actions">' . $btn_html . '</td>'
                . '</tr>';
        }
    } else {
        $html = '<tr class="sba-empty-row"><td colspan="4" style="text-align:center;color:#777;">' . esc_html__('该条件下暂无拦截记录', SBA_TEXT_DOMAIN) . '</td></tr>';
    }

    wp_send_json_success([
        'html'  => $html,
        'pages' => max(1, (int)ceil($total / $per)),
        'total' => $total,
        'date'  => $req_date,
    ]);
}

add_action('wp_ajax_sba_get_threat_ranking', 'sba_ajax_get_threat_ranking');
function sba_ajax_get_threat_ranking() {
    sba_verify_admin_ajax();
    global $wpdb;
    $page = max(1, (int)($_POST['page'] ?? 1));
    $per = 30;
    $off = ($page - 1) * $per;
    $search = isset($_POST['search']) ? trim(sanitize_text_field((string)wp_unslash($_POST['search']))) : '';
    $filter = sanitize_key((string)($_POST['filter'] ?? 'all'));

    if ($page === 1 && sba_has_ram_cache() && sba_ram_add('blk_ajax_flushed', 1, 5)) {
        sba_flush_block_buffers();
    }

    $ban_list = get_option('sba_permanent_ban_list', []);
    if (!is_array($ban_list)) $ban_list = [];
    $compiled_ban = sba_get_compiled_banlist();
    $trust_internal = (int)sba_get_option('trust_internal_ip', 1) === 1;

    $where = 'total_blocks > 0';
    $params = [];
    if ($search !== '') {
        $where .= ' AND ip LIKE %s';
        $params[] = '%' . $wpdb->esc_like($search) . '%';
    }
    if ($filter === 'banned') {
        $exact_bans = array_values(array_filter($ban_list, static function ($b) { return strpos($b, '/') === false; }));
        if (empty($exact_bans)) {
            wp_send_json_success([
                'html'         => '<tr class="sba-empty-row"><td colspan="6" style="text-align:center;color:#777;">' . esc_html__('当前筛选下暂无已封禁威胁 IP', SBA_TEXT_DOMAIN) . '</td></tr>',
                'has_next'     => false,
                'total'        => 0,
                'total_pages'  => 1,
                'current_page' => 1,
            ]);
        }
        $placeholders = implode(',', array_fill(0, count($exact_bans), '%s'));
        $where .= " AND ip IN ($placeholders)";
        $params = array_merge($params, $exact_bans);
    }

    $count_sql = "SELECT COUNT(*) FROM {$wpdb->prefix}sba_threat_summary WHERE $where";
    $total = !empty($params) ? (int)$wpdb->get_var($wpdb->prepare($count_sql, $params)) : (int)$wpdb->get_var($count_sql);

    if ($total === 0) {
        wp_send_json_success([
            'html'         => '<tr class="sba-empty-row"><td colspan="6" style="text-align:center;color:#777;">' . esc_html__('暂无匹配的威胁数据', SBA_TEXT_DOMAIN) . '</td></tr>',
            'has_next'     => false,
            'total'        => 0,
            'total_pages'  => 1,
            'current_page' => 1,
        ]);
    }

    $data_sql = "SELECT ip, total_blocks, last_block_time FROM {$wpdb->prefix}sba_threat_summary WHERE $where ORDER BY total_blocks DESC, last_block_time DESC LIMIT %d, %d";
    $data_params = array_merge($params, [$off, $per + 1]);
    $ranking = $wpdb->get_results($wpdb->prepare($data_sql, $data_params));

    $has_next = count($ranking) > $per;
    if ($has_next) array_pop($ranking);

    $searcher = SBA_IP_Searcher::get_instance();
    $html = '';
    $rank = $off + 1;
    foreach ($ranking as $r) {
        $geo = $searcher->search($r->ip);
        $is_cf = sba_is_cf_official_ip($r->ip);
        $is_internal = sba_is_internal_ip($r->ip);
        $is_wl = sba_is_ip_in_whitelist($r->ip);
        $is_banned = !$is_cf && !($trust_internal && $is_internal) && sba_ip_matches_compiled($r->ip, $compiled_ban);

        $badge = '';
        if ($is_cf) {
            $badge = ' <span class="sba-badge sba-badge-info">Cloudflare</span>';
            $op_btn = '<span class="sba-badge sba-badge-info">' . esc_html__('官方 CDN 保护', SBA_TEXT_DOMAIN) . '</span>';
        } elseif ($trust_internal && $is_internal) {
            $badge = ' <span class="sba-badge sba-badge-info">' . esc_html__('内网/Docker', SBA_TEXT_DOMAIN) . '</span>';
            $op_btn = '<span class="sba-badge sba-badge-info">' . esc_html__('内网保护', SBA_TEXT_DOMAIN) . '</span>';
        } elseif ($is_wl) {
            $op_btn = '<span class="sba-badge sba-badge-ok">' . esc_html__('白名单', SBA_TEXT_DOMAIN) . '</span>';
        } elseif ($is_banned) {
            $op_btn = '<div class="sba-op-group"><span class="sba-badge sba-badge-danger">' . esc_html__('已封禁', SBA_TEXT_DOMAIN) . '</span>'
                . '<button type="button" class="button button-small sba-unban-ip-btn" data-ip="' . esc_attr($r->ip) . '">' . esc_html__('解封', SBA_TEXT_DOMAIN) . '</button></div>';
        } else {
            $op_btn = '<button type="button" class="button button-small sba-ban-ip-btn" data-ip="' . esc_attr($r->ip) . '">' . esc_html__('永久封禁', SBA_TEXT_DOMAIN) . '</button>';
        }

        $html .= '<tr>'
            . '<td data-label="' . esc_attr__('排名', SBA_TEXT_DOMAIN) . '" class="sba-td-rank"><strong>#' . (int)$rank . '</strong></td>'
            . '<td data-label="' . esc_attr__('IP 地址', SBA_TEXT_DOMAIN) . '" class="sba-td-ip"><code class="sba-ip-code">' . esc_html($r->ip) . '</code>' . $badge . '</td>'
            . '<td data-label="' . esc_attr__('归属地', SBA_TEXT_DOMAIN) . '"><small>' . esc_html($geo) . '</small></td>'
            . '<td data-label="' . esc_attr__('拦截次数', SBA_TEXT_DOMAIN) . '" class="sba-td-count"><strong style="color:#d63638;">' . number_format((int)$r->total_blocks) . '</strong></td>'
            . '<td data-label="' . esc_attr__('最后活动', SBA_TEXT_DOMAIN) . '" class="sba-td-nowrap">' . esc_html($r->last_block_time) . '</td>'
            . '<td data-label="' . esc_attr__('操作', SBA_TEXT_DOMAIN) . '" class="sba-td-actions">' . $op_btn . '</td>'
            . '</tr>';
        $rank++;
    }

    wp_send_json_success([
        'html'         => $html,
        'has_next'     => $has_next,
        'total'        => $total,
        'total_pages'  => max(1, (int)ceil($total / $per)),
        'current_page' => $page,
    ]);
}

add_action('wp_ajax_sba_sync_threat_ranking', 'sba_ajax_sync_threat_ranking');
function sba_ajax_sync_threat_ranking() {
    sba_verify_admin_ajax();
    sba_flush_block_buffers();
    global $wpdb;
    $wpdb->last_error = '';
    $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}sba_threat_summary");
    $wpdb->query(
        "INSERT INTO {$wpdb->prefix}sba_threat_summary (ip, total_blocks, last_block_time)
         SELECT ip, COUNT(*), MAX(block_time)
         FROM {$wpdb->prefix}sba_blocked_log
         WHERE ip IS NOT NULL AND ip != '' AND reason NOT LIKE '[CF 放行审计]%'
         GROUP BY ip
         ON DUPLICATE KEY UPDATE total_blocks = VALUES(total_blocks), last_block_time = VALUES(last_block_time)"
    );
    if (!empty($wpdb->last_error)) {
        wp_send_json_error(__('对账失败，数据库错误：', SBA_TEXT_DOMAIN) . $wpdb->last_error);
    }

    // 分批流式扫描（每批 2000 条防 OOM），清除历史残留的 Cloudflare 官方节点与 Docker/内网 IP
    $trust_internal = (int)sba_get_option('trust_internal_ip', 1) === 1;
    $cf_removed = 0;
    $internal_removed = 0;
    $last_ip = '';
    for ($batch = 0; $batch < 500; $batch++) {
        $candidate_ips = $wpdb->get_col($wpdb->prepare(
            "SELECT ip FROM {$wpdb->prefix}sba_threat_summary WHERE ip > %s ORDER BY ip ASC LIMIT 2000",
            $last_ip
        ));
        if (!is_array($candidate_ips) || empty($candidate_ips)) break;
        $last_ip = (string)end($candidate_ips);

        $cf_del = [];
        $int_del = [];
        foreach ($candidate_ips as $cip) {
            if (sba_is_cf_official_ip($cip)) {
                $cf_del[] = $cip;
            } elseif ($trust_internal && sba_is_internal_ip($cip)) {
                $int_del[] = $cip;
            }
        }
        if (!empty($cf_del)) {
            foreach (array_chunk($cf_del, 100) as $chunk) {
                $ph = implode(',', array_fill(0, count($chunk), '%s'));
                $cf_removed += (int)$wpdb->query($wpdb->prepare(
                    "DELETE FROM {$wpdb->prefix}sba_threat_summary WHERE ip IN ($ph)",
                    $chunk
                ));
            }
        }
        if (!empty($int_del)) {
            foreach (array_chunk($int_del, 100) as $chunk) {
                $ph = implode(',', array_fill(0, count($chunk), '%s'));
                $internal_removed += (int)$wpdb->query($wpdb->prepare(
                    "DELETE FROM {$wpdb->prefix}sba_threat_summary WHERE ip IN ($ph)",
                    $chunk
                ));
            }
        }
        if (count($candidate_ips) < 2000) break;
    }

    $count = (int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}sba_threat_summary");
    $msg = sprintf(__('历史数据对账完成！共同步 %d 条威胁 IP 记录。', SBA_TEXT_DOMAIN), $count);
    if ($cf_removed > 0) {
        $msg .= ' ' . sprintf(__('已自动过滤 %d 条 Cloudflare 节点。', SBA_TEXT_DOMAIN), $cf_removed);
    }
    if ($internal_removed > 0) {
        $msg .= ' ' . sprintf(__('已自动过滤 %d 条内网/Docker IP。', SBA_TEXT_DOMAIN), $internal_removed);
    }
    wp_send_json_success(['message' => $msg]);
}

function sba_is_valid_ip_or_cidr($entry) {
    $entry = trim((string)$entry);
    if ($entry === '') return false;
    if (strpos($entry, '/') === false) {
        return (bool)filter_var($entry, FILTER_VALIDATE_IP);
    }
    $parts = explode('/', $entry, 2);
    $ip = trim($parts[0]);
    $mask = trim($parts[1]);
    if (!ctype_digit($mask)) return false;
    $mask_int = (int)$mask;
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return $mask_int >= 0 && $mask_int <= 32;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return $mask_int >= 0 && $mask_int <= 128;
    }
    return false;
}

add_action('wp_ajax_sba_ban_ip', 'sba_ajax_ban_ip');
function sba_ajax_ban_ip() {
    sba_verify_admin_ajax();
    $entry = sanitize_text_field((string)wp_unslash($_POST['ip'] ?? ''));
    if (!sba_is_valid_ip_or_cidr($entry)) {
        wp_send_json_error(__('无效的 IP 或 CIDR 地址格式', SBA_TEXT_DOMAIN));
    }

    $current_admin_ip = sba_get_ip();
    if ($current_admin_ip !== '' && $current_admin_ip !== '0.0.0.0' && sba_ip_in_cidr_list($current_admin_ip, [$entry])) {
        wp_send_json_error(__('不能封禁您当前正在使用的管理员 IP，以免误锁自己', SBA_TEXT_DOMAIN));
    }

    if (strpos($entry, '/') === false && sba_is_cf_official_ip($entry)) {
        wp_send_json_error(__('该 IP 属于 Cloudflare 官方 CDN 节点，禁止永久封禁以免影响全站访问', SBA_TEXT_DOMAIN));
    }

    if ((int)sba_get_option('trust_internal_ip', 1) === 1) {
        $remote_ip = sba_extract_clean_ip($_SERVER['REMOTE_ADDR'] ?? '');
        $hits_internal = (strpos($entry, '/') === false && sba_is_internal_ip($entry))
            || sba_ip_in_cidr_list('127.0.0.1', [$entry])
            || sba_ip_in_cidr_list('172.17.0.1', [$entry])
            || ($remote_ip !== '' && sba_is_internal_ip($remote_ip) && sba_ip_in_cidr_list($remote_ip, [$entry]));
        if ($hits_internal) {
            wp_send_json_error(__('该 IP/网段属于本机或 Docker 内网地址，受内网保护机制限制禁止封禁', SBA_TEXT_DOMAIN));
        }
    }

    if (strpos($entry, '/') === false && sba_is_ip_in_whitelist($entry)) {
        wp_send_json_error(__('此 IP 在白名单中，无法封禁', SBA_TEXT_DOMAIN));
    }

    $ban_list = get_option('sba_permanent_ban_list', []);
    if (!is_array($ban_list)) $ban_list = [];
    if (!in_array($entry, $ban_list, true)) {
        $ban_list[] = $entry;
        update_option('sba_permanent_ban_list', $ban_list, count($ban_list) <= 5000);
        sba_record_block_log($entry, __('管理员手动永久封禁', SBA_TEXT_DOMAIN), '[Admin Console]', false, true);
    }

    wp_send_json_success([
        'message'       => sprintf(__('IP/网段 %s 已被永久封禁', SBA_TEXT_DOMAIN), $entry),
        'ban_list_html' => sba_generate_ban_list_html(),
    ]);
}

add_action('wp_ajax_sba_unban_ip', 'sba_ajax_unban_ip');
function sba_ajax_unban_ip() {
    sba_verify_admin_ajax();
    $ip = sanitize_text_field((string)wp_unslash($_POST['ip'] ?? ''));
    $ban_list = get_option('sba_permanent_ban_list', []);
    if (!is_array($ban_list)) $ban_list = [];

    $new_list = [];
    $removed = false;
    foreach ($ban_list as $item) {
        if ($item === $ip || ($ip !== '' && strpos($ip, '/') === false && strpos($item, '/') === false && sba_ip_in_cidr_list($ip, [$item]))) {
            $removed = true;
            continue;
        }
        $new_list[] = $item;
    }

    if ($removed) {
        update_option('sba_permanent_ban_list', $new_list, count($new_list) <= 5000);
        sba_clear_temp_block($ip);
        sba_ram_delete('ios_st_' . md5($ip));
        wp_send_json_success([
            'message'       => sprintf(__('IP %s 已解除封禁', SBA_TEXT_DOMAIN), $ip),
            'ban_list_html' => sba_generate_ban_list_html(),
        ]);
    } else {
        wp_send_json_error(__('未在封禁列表中找到该 IP', SBA_TEXT_DOMAIN));
    }
}

add_action('wp_ajax_sba_whitelist_ip', 'sba_ajax_whitelist_ip');
function sba_ajax_whitelist_ip() {
    sba_verify_admin_ajax();
    $entry = sanitize_text_field((string)wp_unslash($_POST['ip'] ?? ''));
    if (!sba_is_valid_ip_or_cidr($entry)) {
        wp_send_json_error(__('无效的 IP 或 CIDR 地址格式', SBA_TEXT_DOMAIN));
    }

    $opts = get_option('sba_settings', []);
    if (!is_array($opts)) $opts = sba_get_default_settings();
    if (!sba_is_ip_in_whitelist($entry)) {
        $existing = trim((string)($opts['ip_whitelist'] ?? ''));
        $opts['ip_whitelist'] = $existing !== '' ? ($existing . "\n" . $entry) : $entry;
        update_option('sba_settings', $opts, true);
    }

    // 同步清理该 IP 的永久封禁、临时封禁与登录失败锁定
    $ban_list = get_option('sba_permanent_ban_list', []);
    if (is_array($ban_list) && !empty($ban_list)) {
        $filtered = array_values(array_filter($ban_list, static function ($b) use ($entry) {
            return $b !== $entry && (strpos($entry, '/') !== false || !sba_ip_in_cidr_list($entry, [$b]));
        }));
        if (count($filtered) !== count($ban_list)) {
            update_option('sba_permanent_ban_list', $filtered, count($filtered) <= 5000);
        }
    }
    sba_clear_temp_block($entry);
    sba_ram_delete('ios_st_' . md5($entry));
    global $wpdb;
    $wpdb->delete($wpdb->prefix . 'sba_login_failures', ['ip' => $entry], ['%s']);

    wp_send_json_success(['message' => sprintf(__('已将 %s 加入白名单并解除所有拦截', SBA_TEXT_DOMAIN), $entry)]);
}

add_action('wp_ajax_sba_unlock_ip', 'sba_ajax_unlock_ip');
function sba_ajax_unlock_ip() {
    sba_verify_admin_ajax();
    $ip = sanitize_text_field((string)wp_unslash($_POST['ip'] ?? ''));
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        wp_send_json_error(__('请输入有效的 IP 地址', SBA_TEXT_DOMAIN));
    }
    global $wpdb;
    $wpdb->delete($wpdb->prefix . 'sba_login_failures', ['ip' => $ip], ['%s']);
    sba_clear_temp_block($ip);
    sba_ram_delete('ios_st_' . md5($ip));

    $ban_list = get_option('sba_permanent_ban_list', []);
    if (is_array($ban_list) && !empty($ban_list)) {
        $filtered = array_values(array_filter($ban_list, static function ($b) use ($ip) {
            return $b !== $ip && !sba_ip_in_cidr_list($ip, [$b]);
        }));
        if (count($filtered) !== count($ban_list)) {
            update_option('sba_permanent_ban_list', $filtered, count($filtered) <= 5000);
        }
    }

    wp_send_json_success([
        'message'        => sprintf(__('已清除 IP %s 的全部封禁与登录锁定状态', SBA_TEXT_DOMAIN), $ip),
        'ban_list_html'  => sba_generate_ban_list_html(),
        'lock_list_html' => sba_generate_login_locks_html(),
    ]);
}

add_action('wp_ajax_sba_manual_cleanup', 'sba_ajax_manual_cleanup');
function sba_ajax_manual_cleanup() {
    sba_verify_admin_ajax();
    $res = sba_cleanup_old_data();
    $total = (int)$res['stats'] + (int)$res['blocked'] + (int)$res['login'] + (int)$res['threat'] + (int)($res['transients'] ?? 0);
    wp_send_json_success([
        'message' => sprintf(__('清理完成（保留近 %d 天）：共清理 %d 条过期记录与临时缓存。', SBA_TEXT_DOMAIN), (int)$res['days'], $total),
    ]);
}

add_action('wp_ajax_sba_flush_cache', 'sba_ajax_flush_cache');
function sba_ajax_flush_cache() {
    sba_verify_admin_ajax();
    $today = current_time('Y-m-d');
    $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
    sba_flush_all_buffers($yesterday);
    sba_flush_all_buffers($today);
    sba_flush_block_buffers();
    sba_release_flush_lock($today);
    sba_release_flush_lock($yesterday);
    sba_clear_trend_cache();
    wp_send_json_success(['message' => __('已强制将内存写缓冲（PV/轨迹/拦截/威胁汇总）全部刷入数据库并刷新缓存。', SBA_TEXT_DOMAIN)]);
}

add_action('wp_ajax_sba_export_config', 'sba_ajax_export_config');
function sba_ajax_export_config() {
    sba_verify_admin_ajax();
    $opts = wp_parse_args(get_option('sba_settings', []), sba_get_default_settings());
    // 导出时自动脱敏移除应急密钥，保障配置文件传播安全
    $opts['emergency_entrance_key'] = '';
    $payload = [
        'plugin'             => 'site-behavior-auditor',
        'version'            => SBA_VERSION,
        'exported_at'        => current_time('mysql'),
        'settings'           => $opts,
        'permanent_ban_list' => array_values((array)get_option('sba_permanent_ban_list', [])),
    ];
    wp_send_json_success(['config' => $payload]);
}

add_action('wp_ajax_sba_import_config', 'sba_ajax_import_config');
function sba_ajax_import_config() {
    sba_verify_admin_ajax();
    $raw = isset($_POST['config_json']) ? (string)wp_unslash($_POST['config_json']) : '';
    $data = json_decode($raw, true);
    if (!is_array($data) || ($data['plugin'] ?? '') !== 'site-behavior-auditor' || !is_array($data['settings'] ?? null)) {
        wp_send_json_error(__('配置文件格式无效，请确认是从 SBA 导出的 JSON 文件。', SBA_TEXT_DOMAIN));
    }

    $current = get_option('sba_settings', sba_get_default_settings());
    $incoming = $data['settings'];
    // 保留本机原有应急密钥，避免导入覆盖导致应急通道失效
    if (empty($incoming['emergency_entrance_key']) && !empty($current['emergency_entrance_key'])) {
        $incoming['emergency_entrance_key'] = $current['emergency_entrance_key'];
    }
    $sanitized = sba_sanitize_settings($incoming);
    update_option('sba_settings', $sanitized, true);

    if (isset($data['permanent_ban_list']) && is_array($data['permanent_ban_list'])) {
        $cur_ip = sba_get_ip();
        $trust_internal = !empty($sanitized['trust_internal_ip']);
        $clean_bans = [];
        foreach ($data['permanent_ban_list'] as $b) {
            $b = trim((string)$b);
            if ($b === '' || !sba_is_valid_ip_or_cidr($b)) continue;
            if ($cur_ip !== '' && sba_ip_in_cidr_list($cur_ip, [$b])) continue;
            if (strpos($b, '/') === false && sba_is_cf_official_ip($b)) continue;
            if ($trust_internal && strpos($b, '/') === false && sba_is_internal_ip($b)) continue;
            $clean_bans[] = $b;
        }
        $clean_bans = array_values(array_unique($clean_bans));
        update_option('sba_permanent_ban_list', $clean_bans, count($clean_bans) <= 5000);
    }

    wp_send_json_success(['message' => __('配置导入成功！即将刷新页面...', SBA_TEXT_DOMAIN)]);
}

function sba_generate_login_locks_html() {
    global $wpdb;
    $now_mysql = current_time('mysql');
    $rows = $wpdb->get_results($wpdb->prepare(
        "SELECT ip, failed_count, last_failed_time, banned_until
         FROM {$wpdb->prefix}sba_login_failures
         WHERE banned_until > %s OR failed_count >= 3
         ORDER BY banned_until DESC, failed_count DESC
         LIMIT 50",
        $now_mysql
    ));
    if (empty($rows)) {
        return '<p style="color:#666;margin:0;">' . esc_html__('当前没有处于登录锁定或高频失败状态的 IP。', SBA_TEXT_DOMAIN) . '</p>';
    }
    $searcher = SBA_IP_Searcher::get_instance();
    $now_ts = time();
    $html = '<div class="sba-scroll-x sba-mobile-cards"><table class="sba-table sba-card-table sba-lock-table"><thead><tr>'
        . '<th>' . esc_html__('IP 地址', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('归属地', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('失败次数', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('状态 / 封禁至', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('操作', SBA_TEXT_DOMAIN) . '</th>'
        . '</tr></thead><tbody>';
    foreach ($rows as $row) {
        $geo = $searcher->search($row->ip);
        $is_locked = !empty($row->banned_until) && sba_mysql_to_ts($row->banned_until) > $now_ts;
        $status_html = $is_locked
            ? '<span class="sba-badge sba-badge-danger">' . esc_html__('已锁定至 ', SBA_TEXT_DOMAIN) . esc_html($row->banned_until) . '</span>'
            : '<span class="sba-badge sba-badge-info">' . esc_html__('已触发验证码', SBA_TEXT_DOMAIN) . '</span>';
        $html .= '<tr>'
            . '<td data-label="' . esc_attr__('IP 地址', SBA_TEXT_DOMAIN) . '" class="sba-td-ip"><code class="sba-ip-code">' . esc_html($row->ip) . '</code></td>'
            . '<td data-label="' . esc_attr__('归属地', SBA_TEXT_DOMAIN) . '"><small>' . esc_html($geo) . '</small></td>'
            . '<td data-label="' . esc_attr__('失败次数', SBA_TEXT_DOMAIN) . '" class="sba-td-count"><b>' . (int)$row->failed_count . '</b></td>'
            . '<td data-label="' . esc_attr__('状态', SBA_TEXT_DOMAIN) . '">' . $status_html . '</td>'
            . '<td data-label="' . esc_attr__('操作', SBA_TEXT_DOMAIN) . '" class="sba-td-actions"><button type="button" class="button button-small sba-unlock-ip-btn" data-ip="' . esc_attr($row->ip) . '">' . esc_html__('一键解锁', SBA_TEXT_DOMAIN) . '</button></td>'
            . '</tr>';
    }
    $html .= '</tbody></table></div>';
    return $html;
}

add_action('wp_ajax_sba_whitelist_my_ip', 'sba_ajax_whitelist_my_ip');
function sba_ajax_whitelist_my_ip() {
    sba_verify_admin_ajax();
    $ip = sba_get_ip(true);
    if ($ip === '' || $ip === '0.0.0.0') {
        wp_send_json_error(__('未能识别有效 IP 地址', SBA_TEXT_DOMAIN));
    }
    $opts = get_option('sba_settings', []);
    if (!is_array($opts)) $opts = sba_get_default_settings();
    if (!sba_is_ip_in_whitelist($ip)) {
        $existing = trim((string)($opts['ip_whitelist'] ?? ''));
        $opts['ip_whitelist'] = $existing !== '' ? ($existing . "\n" . $ip) : $ip;
        update_option('sba_settings', $opts, true);
    }
    wp_send_json_success([
        'ip'        => $ip,
        'whitelist' => $opts['ip_whitelist'] ?? $ip,
        'message'   => sprintf(__('已将当前 IP (%s) 加入白名单', SBA_TEXT_DOMAIN), $ip),
    ]);
}

function sba_generate_ban_list_html() {
    $ban_list = get_option('sba_permanent_ban_list', []);
    if (!is_array($ban_list) || empty($ban_list)) {
        return '<p style="color:#666;margin:0;">' . esc_html__('暂无手动封禁的 IP。', SBA_TEXT_DOMAIN) . '</p>';
    }
    $searcher = SBA_IP_Searcher::get_instance();
    $html = '<div class="sba-scroll-x sba-mobile-cards"><table class="sba-table sba-card-table sba-ban-table"><thead><tr>'
        . '<th>' . esc_html__('IP / CIDR 地址', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('归属地', SBA_TEXT_DOMAIN) . '</th>'
        . '<th>' . esc_html__('操作', SBA_TEXT_DOMAIN) . '</th>'
        . '</tr></thead><tbody>';
    foreach ($ban_list as $ip) {
        $is_cidr = strpos($ip, '/') !== false;
        $geo = !$is_cidr ? $searcher->search($ip) : __('CIDR 网段', SBA_TEXT_DOMAIN);
        $tag = '';
        if (!$is_cidr && sba_is_internal_ip($ip)) {
            $tag = ' <span class="sba-badge sba-badge-info">' . esc_html__('内网/Docker', SBA_TEXT_DOMAIN) . '</span>';
        } elseif (!$is_cidr && sba_is_cf_official_ip($ip)) {
            $tag = ' <span class="sba-badge sba-badge-info">Cloudflare</span>';
        }
        $html .= '<tr>'
            . '<td data-label="' . esc_attr__('IP / CIDR', SBA_TEXT_DOMAIN) . '" class="sba-td-ip"><code class="sba-ip-code">' . esc_html($ip) . '</code>' . $tag . '</td>'
            . '<td data-label="' . esc_attr__('归属地', SBA_TEXT_DOMAIN) . '"><small>' . esc_html($geo) . '</small></td>'
            . '<td data-label="' . esc_attr__('操作', SBA_TEXT_DOMAIN) . '" class="sba-td-actions"><button type="button" class="button button-small sba-unban-ip-btn" data-ip="' . esc_attr($ip) . '">' . esc_html__('解除封禁', SBA_TEXT_DOMAIN) . '</button></td>'
            . '</tr>';
    }
    $html .= '</tbody></table></div>';
    return $html;
}

// ==================== 拦截日志 CSV 导出（防公式注入 + 索引范围查询） ====================
function sba_csv_safe_cell($value) {
    $str = (string)$value;
    if ($str !== '' && in_array($str[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
        return "'" . $str;
    }
    return $str;
}

add_action('admin_post_sba_export_blocked_logs', 'sba_handle_export_blocked_logs');
function sba_handle_export_blocked_logs() {
    if (!current_user_can('manage_options')) wp_die(esc_html__('权限不足', SBA_TEXT_DOMAIN), 403);
    check_admin_referer('sba_export_action', 'sba_nonce');

    global $wpdb;
    $table_name = $wpdb->prefix . 'sba_blocked_log';

    $target_date = isset($_GET['target_date']) ? sanitize_text_field((string)wp_unslash($_GET['target_date'])) : current_time('Y-m-d');
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $target_date)) {
        $target_date = current_time('Y-m-d');
    }

    if ($target_date === current_time('Y-m-d')) {
        sba_flush_block_buffers();
    }

    $start_dt = $target_date . ' 00:00:00';
    $end_dt   = sba_next_day($target_date) . ' 00:00:00';

    $has_any = (int)$wpdb->get_var($wpdb->prepare(
        "SELECT 1 FROM `$table_name` WHERE block_time >= %s AND block_time < %s LIMIT 1",
        $start_dt,
        $end_dt
    ));

    if (!$has_any) {
        wp_die(
            esc_html(sprintf(__('日期 %s 暂无拦截数据可供导出', SBA_TEXT_DOMAIN), $target_date)),
            esc_html__('导出提示', SBA_TEXT_DOMAIN),
            ['back_link' => true]
        );
    }

    $filename = 'sba_blocked_' . $target_date . '.csv';
    nocache_headers();
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    $output = fopen('php://output', 'w');
    fwrite($output, "\xEF\xBB\xBF");

    fputcsv($output, [
        __('时间', SBA_TEXT_DOMAIN),
        __('拦截 IP', SBA_TEXT_DOMAIN),
        __('拦截原因', SBA_TEXT_DOMAIN),
        __('目标路径', SBA_TEXT_DOMAIN),
    ]);

    // 流式分批导出（每批 2000 行，最多 200,000 行），百万级攻击日绝不 OOM
    $last_id = 0;
    for ($batch = 0; $batch < 100; $batch++) {
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT id, block_time, ip, reason, target_url FROM `$table_name` WHERE block_time >= %s AND block_time < %s AND id > %d ORDER BY id ASC LIMIT 2000",
            $start_dt,
            $end_dt,
            $last_id
        ), ARRAY_A);
        if (empty($rows)) break;
        foreach ($rows as $row) {
            $last_id = (int)$row['id'];
            fputcsv($output, [
                sba_csv_safe_cell($row['block_time']),
                sba_csv_safe_cell($row['ip']),
                sba_csv_safe_cell($row['reason']),
                sba_csv_safe_cell($row['target_url']),
            ]);
        }
        if (count($rows) < 2000) break;
    }

    fclose($output);
    exit;
}

// ==================== iOS 登录安全计数辅助函数（统一 WP 时区 + 过期自动解封 + 白名单豁免） ====================
function sba_ios_check_rate_limit($ip, $limit = 15) {
    if (sba_is_ip_whitelisted($ip)) return true;
    // 有高速内存缓存时走纯内存小时窗原子计数，彻底免除每次登录/注册请求的 MySQL 写入
    if (sba_has_ram_cache()) {
        $key = 'ios_rl_' . md5($ip) . '_' . intdiv(time(), HOUR_IN_SECONDS);
        return sba_ram_incr($key, HOUR_IN_SECONDS + 60) <= (int)$limit;
    }

    global $wpdb;
    $table = $wpdb->prefix . 'sba_login_failures';
    $row = $wpdb->get_row($wpdb->prepare("SELECT request_count, last_request_time FROM `$table` WHERE ip = %s", $ip));
    $now = current_time('mysql');
    $now_ts = time();

    if (!$row) {
        $wpdb->insert($table, ['ip' => $ip, 'request_count' => 1, 'last_request_time' => $now], ['%s', '%d', '%s']);
        return true;
    }

    $last_ts = sba_mysql_to_ts($row->last_request_time);
    if ($last_ts <= 0 || ($now_ts - $last_ts) >= HOUR_IN_SECONDS) {
        $wpdb->update($table, ['request_count' => 1, 'last_request_time' => $now], ['ip' => $ip], ['%d', '%s'], ['%s']);
        return true;
    }

    $new = (int)$row->request_count + 1;
    $wpdb->update($table, ['request_count' => $new, 'last_request_time' => $now], ['ip' => $ip], ['%d', '%s'], ['%s']);
    return $new <= $limit;
}

function sba_ios_record_failure($ip, $success = false) {
    if (sba_is_ip_whitelisted($ip)) return 0;
    sba_ram_delete('ios_st_' . md5($ip));
    global $wpdb;
    $table = $wpdb->prefix . 'sba_login_failures';
    $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM `$table` WHERE ip = %s", $ip));
    $now = current_time('mysql');
    $now_ts = time();

    if ($success) {
        if ($row) {
            $wpdb->delete($table, ['ip' => $ip], ['%s']);
        }
        return 0;
    }

    if (!$row) {
        $wpdb->insert($table, [
            'ip'                => $ip,
            'failed_count'      => 1,
            'last_failed_time'  => $now,
            'request_count'     => 1,
            'last_request_time' => $now,
        ], ['%s', '%d', '%s', '%d', '%s']);
        return 1;
    }

    // 检查是否处于有效封禁期（严格按 WP 时区换算为 UTC 时间戳比对，彻底消除跨时区误差）
    if (!empty($row->banned_until)) {
        $ban_ts = sba_mysql_to_ts($row->banned_until);
        if ($ban_ts > $now_ts) {
            return 'banned';
        }
        // 封禁期已过期：自动重置计数，避免用户刚解封错一次就被立刻再封 24 小时
        $wpdb->update($table, [
            'failed_count'     => 1,
            'last_failed_time' => $now,
            'banned_until'     => null,
        ], ['ip' => $ip]);
        return 1;
    }

    $new_count = (int)$row->failed_count + 1;
    $banned_until = ($new_count >= 6) ? wp_date('Y-m-d H:i:s', $now_ts + DAY_IN_SECONDS) : null;
    if ($banned_until) {
        sba_record_block_log($ip, __('登录面板连续失败触发 24h 封禁', SBA_TEXT_DOMAIN), '[sba_login_box]');
        // 邮件告警开关 + 每小时最多 5 封节流，防止分布式撞库触发邮件风暴耗尽 SMTP 额度
        if ((int)sba_get_option('enable_alert_email', 1) === 1) {
            if (sba_has_ram_cache()) {
                $allow_mail = sba_ram_incr('alert_mail_hr_' . intdiv($now_ts, HOUR_IN_SECONDS), HOUR_IN_SECONDS + 60) <= 5;
            } else {
                $mail_cnt = (int)get_transient('sba_alert_mail_hour_cnt');
                $allow_mail = $mail_cnt < 5;
                if ($allow_mail) {
                    set_transient('sba_alert_mail_hour_cnt', $mail_cnt + 1, HOUR_IN_SECONDS);
                }
            }
            if ($allow_mail) {
                @wp_mail(
                    get_option('admin_email'),
                    '【' . __('安全提醒', SBA_TEXT_DOMAIN) . '】' . __('IP被封禁', SBA_TEXT_DOMAIN),
                    sprintf(__("IP: %s\n失败次数: %d\n封禁至: %s", SBA_TEXT_DOMAIN), $ip, $new_count, $banned_until)
                );
            }
        }
    }

    $wpdb->update($table, [
        'failed_count'     => $new_count,
        'last_failed_time' => $now,
        'banned_until'     => $banned_until,
    ], ['ip' => $ip]);

    return $new_count;
}

function sba_ios_check_ban_and_captcha($ip, $action = '') {
    $force_captcha = in_array($action, ['register', 'forgot'], true);
    if (sba_is_ip_whitelisted($ip)) {
        return ['banned' => false, 'need_captcha' => $force_captcha];
    }

    $now_ts = time();
    $ram_key = 'ios_st_' . md5($ip);
    if (sba_has_ram_cache()) {
        $cached = sba_ram_get($ram_key, $found);
        if ($found && is_array($cached) && count($cached) === 2) {
            $fc = (int)$cached[0];
            $ban_ts = (int)$cached[1];
            if ($ban_ts > $now_ts) {
                return ['banned' => true, 'need_captcha' => false];
            }
            if ($ban_ts === 0) {
                return ['banned' => false, 'need_captcha' => ($fc >= 3 && $fc < 6) || $force_captcha];
            }
        }
    }

    global $wpdb;
    $row = $wpdb->get_row($wpdb->prepare(
        "SELECT failed_count, banned_until FROM {$wpdb->prefix}sba_login_failures WHERE ip = %s",
        $ip
    ));
    if (!$row) {
        if (sba_has_ram_cache()) sba_ram_set($ram_key, [0, 0], 300);
        return ['banned' => false, 'need_captcha' => $force_captcha];
    }

    if (!empty($row->banned_until)) {
        $ban_ts = sba_mysql_to_ts($row->banned_until);
        if ($ban_ts > $now_ts) {
            if (sba_has_ram_cache()) sba_ram_set($ram_key, [(int)$row->failed_count, $ban_ts], min(300, max(10, $ban_ts - $now_ts)));
            return ['banned' => true, 'need_captcha' => false];
        }
        // 已过期则顺手清理状态
        $wpdb->update(
            $wpdb->prefix . 'sba_login_failures',
            ['failed_count' => 0, 'banned_until' => null],
            ['ip' => $ip]
        );
        if (sba_has_ram_cache()) sba_ram_set($ram_key, [0, 0], 300);
        return ['banned' => false, 'need_captcha' => $force_captcha];
    }

    $fc = (int)$row->failed_count;
    if (sba_has_ram_cache()) sba_ram_set($ram_key, [$fc, 0], 300);
    $need_captcha = ($fc >= 3 && $fc < 6) || $force_captcha;
    return ['banned' => false, 'need_captcha' => $need_captcha];
}

function sba_ios_captcha_key($ip, $form_type) {
    $allowed = ['login', 'reg', 'forgot'];
    if (!in_array($form_type, $allowed, true)) $form_type = 'login';
    return 'sba_captcha_' . $form_type . '_' . md5($ip);
}

function sba_ios_captcha_set($key, $val, $ttl = 300) {
    if (sba_has_ram_cache()) {
        sba_ram_set($key, (string)$val, $ttl);
    } else {
        set_transient($key, (string)$val, $ttl);
    }
}

function sba_ios_captcha_consume($key) {
    if (sba_has_ram_cache()) {
        $val = (string)sba_ram_get($key);
        sba_ram_delete($key);
        return $val;
    }
    $val = (string)get_transient($key);
    delete_transient($key);
    return $val;
}

// ==================== iOS 风格登录 / 注册 / 忘记密码面板 ====================
add_action('wp_enqueue_scripts', 'sba_ios_register_scripts');
function sba_ios_register_scripts() {
    wp_register_script('sba-ios-login-js', '', ['jquery'], SBA_VERSION, true);
}

add_shortcode('sba_login_box', 'sba_ios_login_shortcode');
function sba_ios_login_shortcode() {
    $message = '';
    $msg_type = '';
    if (isset($_GET['sba_message'])) {
        switch ($_GET['sba_message']) {
            case 'reset_sent':
                $message = __('密码重置链接已发送到您的邮箱，请查收。', SBA_TEXT_DOMAIN);
                $msg_type = 'info';
                break;
            case 'reset_success':
                $message = __('密码修改成功，请使用新密码登录。', SBA_TEXT_DOMAIN);
                $msg_type = 'success';
                break;
            case 'activation_success':
                $message = __('账号激活成功！', SBA_TEXT_DOMAIN);
                $msg_type = 'success';
                break;
        }
    }

    $msg_html = '';
    if ($message !== '') {
        $color = $msg_type === 'success' ? '#28cd41' : ($msg_type === 'info' ? '#007aff' : '#ff3b30');
        $msg_html = '<div class="sba-ios-global-message" style="text-align:center;margin-bottom:15px;padding:12px;border-radius:12px;background:' . $color . '14;color:' . $color . ';font-size:14px;border:1px solid ' . $color . '33;">' . esc_html($message) . '</div>';
    }

    if (is_user_logged_in()) {
        $user = wp_get_current_user();
        $avatar = get_avatar($user->ID, 80, '', '', ['class' => 'sba-ios-avatar-img']);
        return '<div class="sba-ios-logged-in">'
            . $msg_html
            . '<div class="sba-ios-avatar">' . $avatar . '</div>'
            . '<div class="sba-ios-welcome">' . esc_html__('欢迎回来', SBA_TEXT_DOMAIN) . '</div>'
            . '<div class="sba-ios-user">' . esc_html($user->display_name) . '</div>'
            . '<div class="sba-ios-links">'
            . '<a href="' . esc_url(admin_url()) . '">' . esc_html__('控制台', SBA_TEXT_DOMAIN) . '</a>'
            . '<a href="' . esc_url(admin_url('profile.php')) . '">' . esc_html__('个人资料', SBA_TEXT_DOMAIN) . '</a>'
            . '<a href="' . esc_url(wp_logout_url(home_url('/'))) . '">' . esc_html__('注销', SBA_TEXT_DOMAIN) . '</a>'
            . '</div></div>'
            . '<style>'
            . '.sba-ios-logged-in{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#fff;color:#1c1c1e;border-radius:20px;box-shadow:0 8px 28px rgba(0,0,0,.08);padding:24px 20px;text-align:center;max-width:380px;margin:24px auto;box-sizing:border-box}'
            . '.sba-ios-avatar{width:80px;height:80px;border-radius:50%;margin:0 auto 16px;background:#f0f0f0;display:flex;align-items:center;justify-content:center;overflow:hidden}'
            . '.sba-ios-avatar img{width:100%;height:100%;object-fit:cover}'
            . '.sba-ios-welcome{font-size:20px;font-weight:600;margin-bottom:8px}'
            . '.sba-ios-user{font-size:17px;color:#007aff;margin-bottom:24px}'
            . '.sba-ios-links a{display:inline-block;margin:0 12px;color:#007aff;text-decoration:none;font-size:15px}'
            . '.sba-ios-links a:hover{text-decoration:underline}'
            . '</style>';
    }

    $can_register = (bool)get_option('users_can_register');
    $nonce = wp_create_nonce('sba_ios_action');

    ob_start();
    ?>
    <div id="sba-ios-login-container" data-nonce="<?php echo esc_attr($nonce); ?>">
        <?php echo $msg_html; ?>
        <div class="sba-ios-card">
            <div class="sba-ios-tabs">
                <button type="button" class="sba-ios-tab active" data-tab="login"><?php esc_html_e('登录', SBA_TEXT_DOMAIN); ?></button>
                <?php if ($can_register): ?>
                <button type="button" class="sba-ios-tab" data-tab="register"><?php esc_html_e('注册', SBA_TEXT_DOMAIN); ?></button>
                <?php endif; ?>
                <button type="button" class="sba-ios-tab" data-tab="forgot"><?php esc_html_e('忘记密码', SBA_TEXT_DOMAIN); ?></button>
            </div>
            <form id="sba-ios-login-form" class="sba-ios-form active" novalidate>
                <div class="sba-ios-field"><input type="text" id="sba-ios-login-username" autocomplete="username" placeholder="<?php esc_attr_e('用户名或邮箱', SBA_TEXT_DOMAIN); ?>"></div>
                <div class="sba-ios-field sba-ios-pwd-wrap"><input type="password" id="sba-ios-login-password" autocomplete="current-password" placeholder="<?php esc_attr_e('密码', SBA_TEXT_DOMAIN); ?>"><button type="button" class="sba-ios-eye" data-target="sba-ios-login-password" aria-label="<?php esc_attr_e('显示或隐藏密码', SBA_TEXT_DOMAIN); ?>">👁</button></div>
                <div class="sba-ios-field checkbox-field"><label><input type="checkbox" id="sba-ios-login-remember" checked> <?php esc_html_e('记住我', SBA_TEXT_DOMAIN); ?></label></div>
                <div id="sba-ios-login-captcha-area" class="sba-ios-captcha-box" style="display:none;">
                    <div class="sba-ios-captcha-row">
                        <span id="sba-ios-login-captcha-question" class="sba-ios-captcha-q"></span>
                        <button type="button" class="sba-ios-captcha-refresh" data-form="login" title="<?php esc_attr_e('换一题', SBA_TEXT_DOMAIN); ?>">↻</button>
                    </div>
                    <div class="sba-ios-field"><input type="text" id="sba-ios-login-captcha" inputmode="numeric" autocomplete="off" placeholder="<?php esc_attr_e('请输入计算结果', SBA_TEXT_DOMAIN); ?>"></div>
                </div>
                <div id="sba-ios-login-message" class="sba-ios-message"></div>
                <button type="submit" id="sba-ios-login-submit" class="sba-ios-button"><?php esc_html_e('登录', SBA_TEXT_DOMAIN); ?></button>
            </form>
            <?php if ($can_register): ?>
            <form id="sba-ios-register-form" class="sba-ios-form" novalidate>
                <div class="sba-ios-field"><input type="text" id="sba-ios-reg-username" autocomplete="username" placeholder="<?php esc_attr_e('用户名', SBA_TEXT_DOMAIN); ?>"></div>
                <div class="sba-ios-field"><input type="email" id="sba-ios-reg-email" autocomplete="email" placeholder="<?php esc_attr_e('邮箱', SBA_TEXT_DOMAIN); ?>"></div>
                <div class="sba-ios-field sba-ios-pwd-wrap"><input type="password" id="sba-ios-reg-password" autocomplete="new-password" placeholder="<?php esc_attr_e('密码（至少8位，含字母与数字）', SBA_TEXT_DOMAIN); ?>"><button type="button" class="sba-ios-eye" data-target="sba-ios-reg-password" aria-label="<?php esc_attr_e('显示或隐藏密码', SBA_TEXT_DOMAIN); ?>">👁</button></div>
                <div id="sba-ios-pwd-strength" class="sba-ios-strength" style="display:none;"><div class="sba-ios-strength-bar"><span id="sba-ios-strength-fill"></span></div><small id="sba-ios-strength-text"></small></div>
                <div class="sba-ios-field sba-ios-pwd-wrap"><input type="password" id="sba-ios-reg-confirm-password" autocomplete="new-password" placeholder="<?php esc_attr_e('确认密码', SBA_TEXT_DOMAIN); ?>"><button type="button" class="sba-ios-eye" data-target="sba-ios-reg-confirm-password" aria-label="<?php esc_attr_e('显示或隐藏密码', SBA_TEXT_DOMAIN); ?>">👁</button></div>
                <div id="sba-ios-reg-captcha-area" class="sba-ios-captcha-box" style="display:none;">
                    <div class="sba-ios-captcha-row">
                        <span id="sba-ios-reg-captcha-question" class="sba-ios-captcha-q"></span>
                        <button type="button" class="sba-ios-captcha-refresh" data-form="reg" title="<?php esc_attr_e('换一题', SBA_TEXT_DOMAIN); ?>">↻</button>
                    </div>
                    <div class="sba-ios-field"><input type="text" id="sba-ios-reg-captcha" inputmode="numeric" autocomplete="off" placeholder="<?php esc_attr_e('请输入计算结果', SBA_TEXT_DOMAIN); ?>"></div>
                </div>
                <div id="sba-ios-reg-message" class="sba-ios-message"></div>
                <button type="submit" id="sba-ios-reg-submit" class="sba-ios-button"><?php esc_html_e('注册', SBA_TEXT_DOMAIN); ?></button>
            </form>
            <?php endif; ?>
            <form id="sba-ios-forgot-form" class="sba-ios-form" novalidate>
                <div class="sba-ios-field"><input type="text" id="sba-ios-forgot-email" autocomplete="username" placeholder="<?php esc_attr_e('用户名或邮箱', SBA_TEXT_DOMAIN); ?>"></div>
                <div id="sba-ios-forgot-captcha-area" class="sba-ios-captcha-box" style="display:none;">
                    <div class="sba-ios-captcha-row">
                        <span id="sba-ios-forgot-captcha-question" class="sba-ios-captcha-q"></span>
                        <button type="button" class="sba-ios-captcha-refresh" data-form="forgot" title="<?php esc_attr_e('换一题', SBA_TEXT_DOMAIN); ?>">↻</button>
                    </div>
                    <div class="sba-ios-field"><input type="text" id="sba-ios-forgot-captcha" inputmode="numeric" autocomplete="off" placeholder="<?php esc_attr_e('请输入计算结果', SBA_TEXT_DOMAIN); ?>"></div>
                </div>
                <div id="sba-ios-forgot-message" class="sba-ios-message"></div>
                <button type="submit" id="sba-ios-forgot-submit" class="sba-ios-button"><?php esc_html_e('发送重置链接', SBA_TEXT_DOMAIN); ?></button>
            </form>
        </div>
    </div>
    <style>
        #sba-ios-login-container{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;max-width:380px;margin:24px auto;padding:0 12px;box-sizing:border-box;color:#1c1c1e}
        .sba-ios-card{background:#fff;color:#1c1c1e;border-radius:20px;box-shadow:0 8px 28px rgba(0,0,0,.08),0 0 0 1px rgba(0,0,0,.04);overflow:hidden}
        .sba-ios-tabs{display:flex;border-bottom:1px solid #e9ecef;background:#fff}
        .sba-ios-tab{flex:1;text-align:center;padding:15px 4px;font-size:16px;font-weight:500;color:#8e8e93;background:none;border:none;border-bottom:2px solid transparent;cursor:pointer;transition:all .2s ease}
        .sba-ios-tab.active{color:#007aff;border-bottom-color:#007aff}
        .sba-ios-form{padding:22px 18px;display:none;margin:0}
        .sba-ios-form.active{display:block}
        .sba-ios-field{margin-bottom:14px;position:relative}
        .sba-ios-field input[type="text"],.sba-ios-field input[type="password"],.sba-ios-field input[type="email"]{width:100%;padding:12px 14px;font-size:16px;border:1px solid #d1d1d6;border-radius:12px;background:#fff;color:#1c1c1e;transition:border-color .2s;box-sizing:border-box;-webkit-appearance:none}
        .sba-ios-pwd-wrap input{padding-right:42px}
        .sba-ios-eye{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:none;cursor:pointer;font-size:16px;padding:4px 6px;color:#8e8e93;line-height:1}
        .sba-ios-eye:hover{color:#007aff}
        .sba-ios-strength{margin:-8px 0 12px;display:flex;align-items:center;gap:8px}
        .sba-ios-strength-bar{flex:1;height:5px;background:#eceef2;border-radius:3px;overflow:hidden}
        #sba-ios-strength-fill{display:block;height:100%;width:0;transition:width .2s,background .2s}
        #sba-ios-strength-text{font-size:12px;color:#666;min-width:28px;text-align:right}
        .sba-ios-field input:focus{outline:none;border-color:#007aff;box-shadow:0 0 0 3px rgba(0,122,255,.12)}
        .checkbox-field{margin:-4px 0 14px;text-align:left}
        .checkbox-field label{font-size:14px;color:#6c6c70;cursor:pointer}
        .sba-ios-field input[type="checkbox"]{width:auto;margin-right:6px;vertical-align:middle}
        .sba-ios-captcha-box{background:#f7f8fa;border-radius:12px;padding:10px 12px 2px;margin-bottom:14px;border:1px solid #eceef2}
        .sba-ios-captcha-row{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
        .sba-ios-captcha-q{font-size:14px;font-weight:600;color:#1c1c1e}
        .sba-ios-captcha-refresh{background:#fff;border:1px solid #d1d1d6;border-radius:8px;padding:4px 10px;cursor:pointer;font-size:15px;color:#007aff;line-height:1.2}
        .sba-ios-captcha-refresh:hover{background:#eef5ff}
        .sba-ios-button{background:#007aff;color:#fff;border:none;border-radius:12px;padding:13px 20px;font-size:16px;font-weight:600;width:100%;cursor:pointer;transition:opacity .2s}
        .sba-ios-button:hover{opacity:.88}
        .sba-ios-button:disabled{opacity:.6;cursor:not-allowed}
        .sba-ios-message{margin:8px 0 12px;font-size:13px;text-align:center;color:#ff3b30;min-height:18px;line-height:1.5}
        .sba-ios-message.is-success{color:#28cd41}
        @media (max-width:480px){#sba-ios-login-container{margin:16px auto;padding:0 6px}.sba-ios-form{padding:18px 14px}}
    </style>
    <?php
    $html = ob_get_clean();

    static $script_added = false;
    if (!$script_added) {
        $script_added = true;
        $i18n = [
            'ajaxurl'           => admin_url('admin-ajax.php'),
            'login'             => __('登录', SBA_TEXT_DOMAIN),
            'register'          => __('注册', SBA_TEXT_DOMAIN),
            'forgot'            => __('发送重置链接', SBA_TEXT_DOMAIN),
            'logging_in'        => __('登录中...', SBA_TEXT_DOMAIN),
            'registering'       => __('注册中...', SBA_TEXT_DOMAIN),
            'sending'           => __('发送中...', SBA_TEXT_DOMAIN),
            'password_mismatch' => __('两次输入的密码不一致。', SBA_TEXT_DOMAIN),
            'password_weak'     => __('密码必须至少8位，且包含字母和数字。', SBA_TEXT_DOMAIN),
            'captcha_required'  => __('请先填写验证码。', SBA_TEXT_DOMAIN),
            'network_error'     => __('网络错误，请稍后重试。', SBA_TEXT_DOMAIN),
            'captcha_question'  => __('验证码：', SBA_TEXT_DOMAIN),
            'banned_message'    => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN),
            'empty_fields'      => __('请填写完整信息。', SBA_TEXT_DOMAIN),
            'pwd_weak_lbl'      => __('弱', SBA_TEXT_DOMAIN),
            'pwd_med_lbl'       => __('中', SBA_TEXT_DOMAIN),
            'pwd_strong_lbl'    => __('强', SBA_TEXT_DOMAIN),
        ];

        $inline_js = <<<'JS'
jQuery(document).ready(function($) {
    var $container = $('#sba-ios-login-container');
    if (!$container.length) return;
    var ajaxUrl = sbaI18n.ajaxurl;
    var nonce = $container.data('nonce') || '';
    var loginCaptchaShown = false, regCaptchaShown = false, forgotCaptchaShown = false;
    var loginNeedCaptcha = false;

    function setMsg(sel, text, isSuccess) {
        $(sel).toggleClass('is-success', !!isSuccess).text(text || '');
    }

    function extractMsg(res, fallback) {
        if (res && res.data && typeof res.data === 'object' && res.data.message) return res.data.message;
        if (res && typeof res.data === 'string') return res.data;
        return fallback || sbaI18n.network_error;
    }

    function loadCaptcha(formType, callback, force) {
        $.post(ajaxUrl, {
            action: 'sba_ios_get_captcha',
            form_type: formType,
            _ajax_nonce: nonce,
            force: force ? 1 : 0
        }, function(res) {
            if (res && res.success && res.data) {
                $('#sba-ios-' + formType + '-captcha-area').show();
                $('#sba-ios-' + formType + '-captcha-question').text(sbaI18n.captcha_question + res.data.question);
                $('#sba-ios-' + formType + '-captcha').val('');
                if (formType === 'login') loginCaptchaShown = true;
                else if (formType === 'reg') regCaptchaShown = true;
                else if (formType === 'forgot') forgotCaptchaShown = true;
                if (callback) callback(true);
            } else {
                if (res && res.data && res.data.banned) {
                    setMsg('#sba-ios-' + formType + '-message', extractMsg(res, sbaI18n.banned_message), false);
                }
                if (callback) callback(false);
            }
        }, 'json');
    }

    function loginCheckCaptcha() {
        $.post(ajaxUrl, { action: 'sba_ios_check_captcha', _ajax_nonce: nonce }, function(res) {
            if (res && res.data && res.data.nonce) {
                nonce = res.data.nonce;
            }
            if (res && res.data && res.data.logged_in) {
                location.reload();
                return;
            }
            if (res && !res.success && res.data && res.data.banned) {
                setMsg('#sba-ios-login-message', sbaI18n.banned_message, false);
                return;
            }
            if (res && res.success && res.data && res.data.need_captcha) {
                loginNeedCaptcha = true;
                if (!loginCaptchaShown) loadCaptcha('login', null, false);
            } else {
                loginNeedCaptcha = false;
                $('#sba-ios-login-captcha-area').hide();
                loginCaptchaShown = false;
            }
        }, 'json');
    }

    function loadRegCaptcha() { loadCaptcha('reg', null, true); }
    function loadForgotCaptcha() { loadCaptcha('forgot', null, true); }

    $('.sba-ios-tab').on('click', function() {
        var tab = $(this).data('tab');
        $('.sba-ios-tab').removeClass('active');
        $(this).addClass('active');
        $('.sba-ios-form').removeClass('active');
        $('#sba-ios-' + tab + '-form').addClass('active');
        $('.sba-ios-message').removeClass('is-success').text('');
        if (tab === 'login') loginCheckCaptcha();
        else if (tab === 'register' && !regCaptchaShown) loadRegCaptcha();
        else if (tab === 'forgot' && !forgotCaptchaShown) loadForgotCaptcha();
    });

    $('.sba-ios-captcha-refresh').on('click', function() {
        var ft = $(this).data('form');
        loadCaptcha(ft, null, ft !== 'login');
    });

    $('.sba-ios-eye').on('click', function() {
        var $inp = $('#' + $(this).data('target'));
        if (!$inp.length) return;
        var isPwd = $inp.attr('type') === 'password';
        $inp.attr('type', isPwd ? 'text' : 'password');
        $(this).text(isPwd ? '🙈' : '👁');
    });

    $('#sba-ios-reg-password').on('input', function() {
        var v = $(this).val();
        var $box = $('#sba-ios-pwd-strength');
        if (!v) { $box.hide(); return; }
        $box.show();
        var score = 0;
        if (v.length >= 8) score++;
        if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
        if (/[0-9]/.test(v)) score++;
        if (/[^a-zA-Z0-9]/.test(v) || v.length >= 12) score++;
        var pct = score <= 1 ? '33%' : (score <= 2 ? '66%' : '100%');
        var clr = score <= 1 ? '#ff3b30' : (score <= 2 ? '#ff9500' : '#28cd41');
        var lbl = score <= 1 ? sbaI18n.pwd_weak_lbl : (score <= 2 ? sbaI18n.pwd_med_lbl : sbaI18n.pwd_strong_lbl);
        $('#sba-ios-strength-fill').css({ width: pct, background: clr });
        $('#sba-ios-strength-text').text(lbl).css('color', clr);
    });

    $('#sba-ios-login-form').on('submit', function(e) {
        e.preventDefault();
        var user = $.trim($('#sba-ios-login-username').val());
        var pwd = $('#sba-ios-login-password').val();
        if (!user || !pwd) {
            setMsg('#sba-ios-login-message', sbaI18n.empty_fields, false);
            return;
        }
        if (loginNeedCaptcha && !$.trim($('#sba-ios-login-captcha').val())) {
            setMsg('#sba-ios-login-message', sbaI18n.captcha_required, false);
            return;
        }
        var btn = $('#sba-ios-login-submit');
        btn.prop('disabled', true).text(sbaI18n.logging_in);
        setMsg('#sba-ios-login-message', '', false);
        $.post(ajaxUrl, {
            action: 'sba_ios_login',
            username: user,
            password: pwd,
            remember: $('#sba-ios-login-remember').is(':checked') ? 1 : 0,
            captcha: $.trim($('#sba-ios-login-captcha').val()),
            _ajax_nonce: nonce
        }, function(res) {
            if (res && res.success) {
                setMsg('#sba-ios-login-message', extractMsg(res, ''), true);
                location.reload();
            } else {
                setMsg('#sba-ios-login-message', extractMsg(res), false);
                if (res && res.data && res.data.need_captcha) {
                    loginNeedCaptcha = true;
                    loginCaptchaShown = false;
                    loadCaptcha('login', null, false);
                } else if (res && res.data && res.data.banned) {
                    $('#sba-ios-login-captcha-area').hide();
                    loginNeedCaptcha = false;
                    loginCaptchaShown = false;
                }
                btn.prop('disabled', false).text(sbaI18n.login);
            }
        }, 'json').fail(function() {
            setMsg('#sba-ios-login-message', sbaI18n.network_error, false);
            btn.prop('disabled', false).text(sbaI18n.login);
        });
    });

    $('#sba-ios-register-form').on('submit', function(e) {
        e.preventDefault();
        if (!regCaptchaShown) {
            loadRegCaptcha();
            setMsg('#sba-ios-reg-message', sbaI18n.captcha_required, false);
            return;
        }
        var username = $.trim($('#sba-ios-reg-username').val());
        var email = $.trim($('#sba-ios-reg-email').val());
        var pwd = $('#sba-ios-reg-password').val();
        var confirmPwd = $('#sba-ios-reg-confirm-password').val();
        var captcha = $.trim($('#sba-ios-reg-captcha').val());
        if (!username || !email || !pwd) {
            setMsg('#sba-ios-reg-message', sbaI18n.empty_fields, false);
            return;
        }
        if (pwd !== confirmPwd) {
            setMsg('#sba-ios-reg-message', sbaI18n.password_mismatch, false);
            return;
        }
        if (pwd.length < 8 || !/[a-zA-Z]/.test(pwd) || !/[0-9]/.test(pwd)) {
            setMsg('#sba-ios-reg-message', sbaI18n.password_weak, false);
            return;
        }
        if (!captcha) {
            setMsg('#sba-ios-reg-message', sbaI18n.captcha_required, false);
            return;
        }
        var btn = $('#sba-ios-reg-submit');
        btn.prop('disabled', true).text(sbaI18n.registering);
        setMsg('#sba-ios-reg-message', '', false);
        $.post(ajaxUrl, {
            action: 'sba_ios_register',
            username: username,
            email: email,
            password: pwd,
            captcha: captcha,
            _ajax_nonce: nonce
        }, function(res) {
            if (res && res.success) {
                setMsg('#sba-ios-reg-message', extractMsg(res), true);
                $('#sba-ios-register-form')[0].reset();
                regCaptchaShown = false;
                loadRegCaptcha();
                btn.prop('disabled', false).text(sbaI18n.register);
            } else {
                setMsg('#sba-ios-reg-message', extractMsg(res), false);
                if (res && res.data && res.data.refresh_captcha !== false) {
                    regCaptchaShown = false;
                    loadRegCaptcha();
                }
                btn.prop('disabled', false).text(sbaI18n.register);
            }
        }, 'json').fail(function() {
            setMsg('#sba-ios-reg-message', sbaI18n.network_error, false);
            btn.prop('disabled', false).text(sbaI18n.register);
        });
    });

    $('#sba-ios-forgot-form').on('submit', function(e) {
        e.preventDefault();
        if (!forgotCaptchaShown) {
            loadForgotCaptcha();
            setMsg('#sba-ios-forgot-message', sbaI18n.captcha_required, false);
            return;
        }
        var email = $.trim($('#sba-ios-forgot-email').val());
        var captcha = $.trim($('#sba-ios-forgot-captcha').val());
        if (!email) {
            setMsg('#sba-ios-forgot-message', sbaI18n.empty_fields, false);
            return;
        }
        if (!captcha) {
            setMsg('#sba-ios-forgot-message', sbaI18n.captcha_required, false);
            return;
        }
        var btn = $('#sba-ios-forgot-submit');
        btn.prop('disabled', true).text(sbaI18n.sending);
        setMsg('#sba-ios-forgot-message', '', false);
        $.post(ajaxUrl, {
            action: 'sba_ios_forgot',
            email: email,
            captcha: captcha,
            _ajax_nonce: nonce
        }, function(res) {
            if (res && res.success) {
                setMsg('#sba-ios-forgot-message', extractMsg(res), true);
            } else {
                setMsg('#sba-ios-forgot-message', extractMsg(res), false);
            }
            forgotCaptchaShown = false;
            loadForgotCaptcha();
            btn.prop('disabled', false).text(sbaI18n.forgot);
        }, 'json').fail(function() {
            setMsg('#sba-ios-forgot-message', sbaI18n.network_error, false);
            btn.prop('disabled', false).text(sbaI18n.forgot);
        });
    });

    loginCheckCaptcha();
    if (window.history && window.history.replaceState) {
        var url = new URL(window.location.href);
        if (url.searchParams.has('sba_message')) {
            url.searchParams.delete('sba_message');
            window.history.replaceState({}, document.title, url.toString());
        }
    }
});
JS;

        wp_enqueue_script('sba-ios-login-js');
        wp_localize_script('sba-ios-login-js', 'sbaI18n', $i18n);
        wp_add_inline_script('sba-ios-login-js', $inline_js);
    }

    return $html;
}

// iOS 登录面板 AJAX 处理（同时注册已登录态回调，避免多标签页已登录后提交返回“网络错误”）
add_action('wp_ajax_sba_ios_check_captcha', 'sba_ios_ajax_already_logged_in');
add_action('wp_ajax_sba_ios_login', 'sba_ios_ajax_already_logged_in');
add_action('wp_ajax_sba_ios_register', 'sba_ios_ajax_already_logged_in');
add_action('wp_ajax_sba_ios_forgot', 'sba_ios_ajax_already_logged_in');
add_action('wp_ajax_sba_ios_get_captcha', 'sba_ios_ajax_already_logged_in');
function sba_ios_ajax_already_logged_in() {
    wp_send_json_success(['logged_in' => true, 'message' => __('您已登录，正在刷新页面...', SBA_TEXT_DOMAIN)]);
}

add_action('wp_ajax_nopriv_sba_ios_check_captcha', 'sba_ios_ajax_check_captcha');
function sba_ios_ajax_check_captcha() {
    // 只读查询接口：同时下发最新 nonce，彻底解决全站静态 HTML 缓存导致 24h 后 nonce 过期的问题
    $ip = sba_get_ip();
    $fresh_nonce = wp_create_nonce('sba_ios_action');
    $status = sba_ios_check_ban_and_captcha($ip);
    if ($status['banned']) {
        wp_send_json_error(['banned' => true, 'nonce' => $fresh_nonce]);
    }
    wp_send_json_success(['need_captcha' => $status['need_captcha'], 'nonce' => $fresh_nonce]);
}

add_action('wp_ajax_nopriv_sba_ios_get_captcha', 'sba_ios_ajax_get_captcha');
function sba_ios_ajax_get_captcha() {
    if (!check_ajax_referer('sba_ios_action', '_ajax_nonce', false)) {
        wp_send_json_error(['message' => __('页面已过期，请刷新页面后重试。', SBA_TEXT_DOMAIN)]);
    }
    $ip = sba_get_ip();
    $form_type = sanitize_key((string)($_POST['form_type'] ?? 'login'));
    $force = (int)($_POST['force'] ?? 0);
    $status = sba_ios_check_ban_and_captcha($ip, $force ? 'register' : '');
    if ($status['banned']) {
        wp_send_json_error(['banned' => true, 'message' => __('您已被封禁24小时，请稍后再试。', SBA_TEXT_DOMAIN)]);
    }
    if (!$status['need_captcha'] && !$force) {
        wp_send_json_error(['message' => __('当前无需验证码', SBA_TEXT_DOMAIN)]);
    }
    $num1 = wp_rand(1, 9);
    $num2 = wp_rand(1, 9);
    $answer = $num1 + $num2;
    sba_ios_captcha_set(sba_ios_captcha_key($ip, $form_type), (string)$answer, 300);
    wp_send_json_success(['question' => "$num1 + $num2 = ?"]);
}

add_action('wp_ajax_nopriv_sba_ios_login', 'sba_ios_ajax_login');
function sba_ios_ajax_login() {
    if (!check_ajax_referer('sba_ios_action', '_ajax_nonce', false)) {
        wp_send_json_error(['message' => __('页面已过期，请刷新页面后重试。', SBA_TEXT_DOMAIN)]);
    }
    $ip = sba_get_ip();
    if (!sba_ios_check_rate_limit($ip, 15)) {
        wp_send_json_error(['message' => __('操作过于频繁，请稍后再试。', SBA_TEXT_DOMAIN)]);
    }
    $status = sba_ios_check_ban_and_captcha($ip, 'login');
    if ($status['banned']) {
        wp_send_json_error(['banned' => true, 'message' => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN)]);
    }

    // 严格按服务端状态校验验证码，不再信任前端传入的 need_captcha 字段
    if ($status['need_captcha']) {
        $cap_key = sba_ios_captcha_key($ip, 'login');
        $stored = sba_ios_captcha_consume($cap_key);
        $input = trim((string)wp_unslash($_POST['captcha'] ?? ''));
        if ($stored === '' || $input === '' || !hash_equals($stored, $input)) {
            $count = sba_ios_record_failure($ip, false);
            if ($count === 'banned' || (is_int($count) && $count >= 6)) {
                wp_send_json_error(['banned' => true, 'message' => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN)]);
            }
            wp_send_json_error(['message' => __('验证码错误，请重新输入。', SBA_TEXT_DOMAIN), 'need_captcha' => true]);
        }
    }

    $username = sanitize_text_field(trim((string)wp_unslash($_POST['username'] ?? '')));
    $password = (string)wp_unslash($_POST['password'] ?? '');
    $remember = !empty($_POST['remember']);
    if ($username === '' || $password === '') {
        wp_send_json_error(['message' => __('请输入用户名和密码。', SBA_TEXT_DOMAIN), 'need_captcha' => $status['need_captcha']]);
    }

    if (!defined('SBA_IOS_LOGIN_IN_PROGRESS')) {
        define('SBA_IOS_LOGIN_IN_PROGRESS', true);
    }

    $user = wp_signon([
        'user_login'    => $username,
        'user_password' => $password,
        'remember'      => $remember,
    ], is_ssl());

    if (is_wp_error($user)) {
        usleep(400000);
        $count = sba_ios_record_failure($ip, false);
        if ($count === 'banned' || (is_int($count) && $count >= 6)) {
            wp_send_json_error(['banned' => true, 'message' => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN)]);
        }
        // 使用统一友好提示，既防止用户名枚举，也避免 WordPress 默认错误信息中包含被封锁的 wp-login.php 链接
        wp_send_json_error([
            'message'      => __('用户名或密码不正确，请重试。', SBA_TEXT_DOMAIN),
            'need_captcha' => (is_int($count) && $count >= 3 && $count < 6),
        ]);
    }

    $activated = get_user_meta($user->ID, '_activated', true);
    if ($activated !== '' && $activated !== '1') {
        wp_clear_auth_cookie();
        wp_send_json_error(['message' => __('账号尚未激活，请先查收激活邮件完成激活。', SBA_TEXT_DOMAIN)]);
    }

    sba_ios_record_failure($ip, true);
    wp_set_current_user($user->ID);
    wp_send_json_success(['message' => __('登录成功，正在跳转...', SBA_TEXT_DOMAIN)]);
}

add_action('wp_ajax_nopriv_sba_ios_register', 'sba_ios_ajax_register');
function sba_ios_ajax_register() {
    if (!check_ajax_referer('sba_ios_action', '_ajax_nonce', false)) {
        wp_send_json_error(['message' => __('页面已过期，请刷新页面后重试。', SBA_TEXT_DOMAIN)]);
    }
    if (!get_option('users_can_register')) {
        wp_send_json_error(['message' => __('站点当前未开放新用户注册。', SBA_TEXT_DOMAIN), 'refresh_captcha' => false]);
    }

    $ip = sba_get_ip();
    if (!sba_ios_check_rate_limit($ip, 15)) {
        wp_send_json_error(['message' => __('操作过于频繁，请稍后再试。', SBA_TEXT_DOMAIN)]);
    }
    $status = sba_ios_check_ban_and_captcha($ip, 'register');
    if ($status['banned']) {
        wp_send_json_error(['banned' => true, 'message' => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN)]);
    }

    $cap_key = sba_ios_captcha_key($ip, 'reg');
    $stored = sba_ios_captcha_consume($cap_key);
    $input = trim((string)wp_unslash($_POST['captcha'] ?? ''));
    if ($stored === '' || $input === '' || !hash_equals($stored, $input)) {
        sba_ios_record_failure($ip, false);
        wp_send_json_error(['message' => __('验证码错误，请重新输入。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }

    $username = sanitize_user(trim((string)wp_unslash($_POST['username'] ?? '')), false);
    $email    = sanitize_email(trim((string)wp_unslash($_POST['email'] ?? '')));
    $password = (string)wp_unslash($_POST['password'] ?? '');

    // 普通表单输入校验错误只提示并刷新验证码，不计入 24 小时暴力破解封禁
    if ($username === '' || $email === '' || $password === '') {
        wp_send_json_error(['message' => __('所有字段都不能为空。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }
    if (!validate_username($username)) {
        wp_send_json_error(['message' => __('用户名包含不支持的非法字符，请修改后重试。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }
    if (!is_email($email)) {
        wp_send_json_error(['message' => __('请输入有效的邮箱地址。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }
    if (strlen($password) < 8 || !preg_match('/[a-zA-Z]/', $password) || !preg_match('/[0-9]/', $password)) {
        wp_send_json_error(['message' => __('密码必须至少8位，且包含字母和数字。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }
    if (username_exists($username)) {
        wp_send_json_error(['message' => __('用户名已存在，请更换。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }
    if (email_exists($email)) {
        wp_send_json_error(['message' => __('邮箱已被注册，请更换或尝试找回密码。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }

    $user_id = wp_create_user($username, $password, $email);
    if (is_wp_error($user_id)) {
        wp_send_json_error(['message' => $user_id->get_error_message(), 'refresh_captcha' => true]);
    }

    $activation_key = wp_generate_password(24, false);
    update_user_meta($user_id, '_activation_key', $activation_key);
    update_user_meta($user_id, '_activation_key_time', time());
    update_user_meta($user_id, '_activated', '0');

    $activation_url = add_query_arg([
        'action' => 'sba_activate',
        'user'   => $user_id,
        'key'    => $activation_key,
    ], home_url('/'));
    $subject = sprintf(__('请激活您的账号 - %s', SBA_TEXT_DOMAIN), get_bloginfo('name'));
    $message = sprintf(
        __("您好 %s,\n\n请点击以下链接激活您的账号（链接24小时内有效）：\n%s\n\n如果没有注册过，请忽略此邮件。", SBA_TEXT_DOMAIN),
        $username,
        $activation_url
    );

    $sent = wp_mail($email, $subject, $message);
    if (!$sent) {
        if (!function_exists('wp_delete_user')) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
        }
        wp_delete_user($user_id);
        wp_send_json_error(['message' => __('激活邮件发送失败，请联系管理员检查 SMTP 配置。', SBA_TEXT_DOMAIN), 'refresh_captcha' => true]);
    }

    sba_ios_record_failure($ip, true);
    wp_send_json_success(['message' => __('注册成功，请查收激活邮件完成激活。', SBA_TEXT_DOMAIN)]);
}

add_action('wp_ajax_nopriv_sba_ios_forgot', 'sba_ios_ajax_forgot');
function sba_ios_ajax_forgot() {
    if (!check_ajax_referer('sba_ios_action', '_ajax_nonce', false)) {
        wp_send_json_error(['message' => __('页面已过期，请刷新页面后重试。', SBA_TEXT_DOMAIN)]);
    }
    $ip = sba_get_ip();
    if (!sba_ios_check_rate_limit($ip, 15)) {
        wp_send_json_error(['message' => __('操作过于频繁，请稍后再试。', SBA_TEXT_DOMAIN)]);
    }
    $status = sba_ios_check_ban_and_captcha($ip, 'forgot');
    if ($status['banned']) {
        wp_send_json_error(['banned' => true, 'message' => __('由于多次失败，您的IP已被封禁24小时。', SBA_TEXT_DOMAIN)]);
    }

    $cap_key = sba_ios_captcha_key($ip, 'forgot');
    $stored = sba_ios_captcha_consume($cap_key);
    $input = trim((string)wp_unslash($_POST['captcha'] ?? ''));
    if ($stored === '' || $input === '' || !hash_equals($stored, $input)) {
        sba_ios_record_failure($ip, false);
        wp_send_json_error(['message' => __('验证码错误，请重新输入。', SBA_TEXT_DOMAIN)]);
    }

    $login = sanitize_text_field(trim((string)wp_unslash($_POST['email'] ?? '')));
    if ($login === '') {
        wp_send_json_error(['message' => __('请输入用户名或邮箱。', SBA_TEXT_DOMAIN)]);
    }

    $user = is_email($login) ? get_user_by('email', $login) : get_user_by('login', $login);
    // 防止用户/邮箱枚举：账号不存在时也返回统一的成功提示
    $unified_msg = __('如果该用户名或邮箱已注册，重置链接已发送至对应邮箱，请查收。', SBA_TEXT_DOMAIN);
    if (!$user) {
        usleep(300000);
        wp_send_json_success(['message' => $unified_msg]);
    }

    $key = get_password_reset_key($user);
    if (is_wp_error($key)) {
        wp_send_json_error(['message' => __('无法生成重置链接，请稍后重试。', SBA_TEXT_DOMAIN)]);
    }

    $reset_url = network_site_url('wp-login.php?action=rp&key=' . rawurlencode($key) . '&login=' . rawurlencode($user->user_login), 'login');
    $subject = sprintf(__('重置密码 - %s', SBA_TEXT_DOMAIN), get_bloginfo('name'));
    $message = sprintf(__("请点击以下链接重置密码（链接24小时内有效）：\n%s", SBA_TEXT_DOMAIN), $reset_url);
    $sent = wp_mail($user->user_email, $subject, $message);
    if ($sent) {
        sba_ios_record_failure($ip, true);
        wp_send_json_success(['message' => $unified_msg]);
    } else {
        wp_send_json_error(['message' => __('邮件发送失败，请联系管理员检查 SMTP 配置。', SBA_TEXT_DOMAIN)]);
    }
}

add_action('init', 'sba_activation_handler', 10);
function sba_activation_handler() {
    if (!isset($_GET['action']) || $_GET['action'] !== 'sba_activate') return;

    $user_id = isset($_GET['user']) ? (int)$_GET['user'] : 0;
    $key     = isset($_GET['key']) ? sanitize_text_field((string)wp_unslash($_GET['key'])) : '';
    if ($user_id <= 0 || $key === '' || !get_userdata($user_id)) {
        wp_die(esc_html__('激活链接无效。', SBA_TEXT_DOMAIN), esc_html__('激活失败', SBA_TEXT_DOMAIN), ['response' => 400]);
    }

    $stored_key = (string)get_user_meta($user_id, '_activation_key', true);
    if ($stored_key === '' || get_user_meta($user_id, '_activated', true) === '1') {
        wp_die(esc_html__('激活链接无效或已使用。', SBA_TEXT_DOMAIN), esc_html__('激活失败', SBA_TEXT_DOMAIN), ['response' => 400]);
    }

    $key_time = (int)get_user_meta($user_id, '_activation_key_time', true);
    if ($key_time > 0 && (time() - $key_time) > DAY_IN_SECONDS) {
        delete_user_meta($user_id, '_activation_key');
        delete_user_meta($user_id, '_activation_key_time');
        wp_die(esc_html__('激活链接已超过 24 小时有效期，请重新注册或联系管理员。', SBA_TEXT_DOMAIN), esc_html__('激活已过期', SBA_TEXT_DOMAIN), ['response' => 400]);
    }

    if (hash_equals($stored_key, $key)) {
        update_user_meta($user_id, '_activated', '1');
        delete_user_meta($user_id, '_activation_key');
        delete_user_meta($user_id, '_activation_key_time');
        wp_set_current_user($user_id);
        wp_set_auth_cookie($user_id, false, is_ssl());
        wp_redirect(add_query_arg('sba_message', 'activation_success', home_url('/')));
        exit;
    }

    wp_die(esc_html__('激活码不正确。', SBA_TEXT_DOMAIN), esc_html__('激活失败', SBA_TEXT_DOMAIN), ['response' => 400]);
}

// ==================== 管理菜单、设置清洗与全局后台样式 ====================
add_action('admin_menu', 'sba_admin_menu');
function sba_admin_menu() {
    add_menu_page(__('全行为审计', SBA_TEXT_DOMAIN), __('全行为审计', SBA_TEXT_DOMAIN), 'manage_options', 'sba_audit', 'sba_audit_dashboard', 'dashicons-shield-alt');
    add_submenu_page('sba_audit', __('防御设置', SBA_TEXT_DOMAIN), __('防御设置', SBA_TEXT_DOMAIN), 'manage_options', 'sba_settings', 'sba_settings_page');
    add_submenu_page('sba_audit', __('威胁排行榜', SBA_TEXT_DOMAIN), __('威胁排行榜', SBA_TEXT_DOMAIN), 'manage_options', 'sba_threat_ranking', 'sba_threat_ranking_page');
    add_submenu_page('sba_audit', __('SMTP 邮件', SBA_TEXT_DOMAIN), __('SMTP 邮件', SBA_TEXT_DOMAIN), 'manage_options', 'sba-smtp', 'sba_smtp_page');
}

add_action('admin_init', function () {
    register_setting('sba_settings_group', 'sba_settings', [
        'type'              => 'array',
        'sanitize_callback' => 'sba_sanitize_settings',
        'default'           => sba_get_default_settings(),
    ]);
});

function sba_sanitize_settings($input) {
    $prev = get_option('sba_settings', sba_get_default_settings());
    if (!is_array($prev)) $prev = sba_get_default_settings();
    if (!is_array($input)) return $prev;

    $clean = [];
    $clean['auto_block_limit']   = max(0, (int)($input['auto_block_limit'] ?? 0));
    $clean['auto_ban_threshold'] = max(0, (int)($input['auto_ban_threshold'] ?? 0));
    $clean['log_retention_days'] = max(7, min(180, (int)($input['log_retention_days'] ?? 30)));

    $allowed_sources = ['REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR'];
    $src = sanitize_text_field((string)($input['ip_source'] ?? 'REMOTE_ADDR'));
    $clean['ip_source'] = in_array($src, $allowed_sources, true) ? $src : 'REMOTE_ADDR';

    $allowed_cache_modes = ['auto', 'direct'];
    $cmode = sanitize_key((string)($input['cache_mode'] ?? 'auto'));
    $clean['cache_mode'] = in_array($cmode, $allowed_cache_modes, true) ? $cmode : 'auto';

    // 布尔复选框：未勾选时显式保存为 0，彻底解决取消勾选后无法关闭的 BUG
    $clean['enable_ajax_patch']        = !empty($input['enable_ajax_patch']) ? 1 : 0;
    $clean['enable_cookie_check']      = !empty($input['enable_cookie_check']) ? 1 : 0;
    $clean['enable_login_lock']        = !empty($input['enable_login_lock']) ? 1 : 0;
    $clean['enable_rest_lock']         = !empty($input['enable_rest_lock']) ? 1 : 0;
    $clean['enable_alert_email']       = !empty($input['enable_alert_email']) ? 1 : 0;
    $clean['trust_internal_ip']        = !empty($input['trust_internal_ip']) ? 1 : 0;
    $clean['delete_data_on_uninstall'] = !empty($input['delete_data_on_uninstall']) ? 1 : 0;
    $clean['ssrf_prevent_dns_rebind']  = !empty($input['ssrf_prevent_dns_rebind']) ? 1 : 0;

    $clean['user_whitelist']         = sanitize_text_field(trim((string)($input['user_whitelist'] ?? '')));
    $clean['emergency_entrance_key'] = sanitize_text_field(trim((string)($input['emergency_entrance_key'] ?? '')));
    $clean['ip_whitelist']           = sanitize_textarea_field(trim((string)($input['ip_whitelist'] ?? '')));
    $clean['evil_paths']             = sanitize_text_field(trim((string)($input['evil_paths'] ?? '')));
    $clean['rest_whitelist']         = sanitize_text_field(trim((string)($input['rest_whitelist'] ?? '')));
    $clean['outbound_whitelist']     = sanitize_textarea_field(trim((string)($input['outbound_whitelist'] ?? '')));
    $clean['ssrf_blacklist']         = sanitize_text_field(trim((string)($input['ssrf_blacklist'] ?? '')));

    // 校验自定义前台登录页地址
    $custom_login = trim((string)($input['custom_login_url'] ?? ''));
    if ($custom_login !== '') {
        if (filter_var($custom_login, FILTER_VALIDATE_URL) && stripos($custom_login, 'wp-login.php') === false) {
            $clean['custom_login_url'] = esc_url_raw($custom_login);
        } else {
            add_settings_error('sba_settings', 'invalid_custom_login', __('「自定义前台登录页」必须是有效的网址且不能指向 wp-login.php。', SBA_TEXT_DOMAIN), 'error');
            $clean['custom_login_url'] = '';
        }
    } else {
        $clean['custom_login_url'] = '';
    }

    // 校验爬虫正则，防止语法错误导致前台报错
    $scraper = trim((string)($input['scraper_paths'] ?? ''));
    if ($scraper !== '' && @preg_match('/' . str_replace('/', '\/', $scraper) . '/i', '') === false) {
        add_settings_error('sba_settings', 'invalid_scraper_regex', __('「爬虫特征正则」格式有误，已保留上次的有效配置。', SBA_TEXT_DOMAIN), 'error');
        $clean['scraper_paths'] = $prev['scraper_paths'] ?? 'feed=|rest_route=|[\?&]m=|\?p=';
    } else {
        $clean['scraper_paths'] = $scraper;
    }

    // 校验拦截重定向 URL，禁止指向本站域名避免死循环
    $target_url = trim((string)($input['block_target_url'] ?? ''));
    if ($target_url !== '') {
        $scheme = strtolower((string)parse_url($target_url, PHP_URL_SCHEME));
        $target_host = strtolower((string)parse_url($target_url, PHP_URL_HOST));
        $site_host = strtolower((string)parse_url(home_url(), PHP_URL_HOST));
        if (!filter_var($target_url, FILTER_VALIDATE_URL) || !in_array($scheme, ['http', 'https'], true)) {
            add_settings_error('sba_settings', 'invalid_redirect_url', __('「拦截重定向」必须是有效的 http:// 或 https:// 地址。', SBA_TEXT_DOMAIN), 'error');
            $clean['block_target_url'] = '';
        } elseif ($target_host !== '' && $target_host === $site_host) {
            add_settings_error('sba_settings', 'self_redirect_url', __('「拦截重定向」不能指向本站域名，否则会引发重定向死循环，已自动清空。', SBA_TEXT_DOMAIN), 'error');
            $clean['block_target_url'] = '';
        } else {
            $clean['block_target_url'] = esc_url_raw($target_url);
        }
    } else {
        $clean['block_target_url'] = '';
    }

    // 若用户从自动缓存模式切换为强制直写模式，先将内存中尚未刷盘的数据安全落库
    if (($prev['cache_mode'] ?? 'auto') !== 'direct' && $clean['cache_mode'] === 'direct' && sba_has_ram_cache()) {
        $today = current_time('Y-m-d');
        $yesterday = wp_date('Y-m-d', time() - DAY_IN_SECONDS);
        sba_flush_all_buffers($yesterday);
        sba_flush_all_buffers($today);
        sba_flush_block_buffers();
    }

    return $clean;
}

add_action('admin_head', 'sba_admin_shared_styles');
function sba_admin_shared_styles() {
    $screen = function_exists('get_current_screen') ? get_current_screen() : null;
    if (!$screen) return;
    $is_sba = (
        strpos($screen->id, 'sba_') !== false ||
        strpos($screen->id, 'sba-') !== false ||
        strpos($screen->id, 'toplevel_page_sba_audit') !== false
    );
    if (!$is_sba) return;
    ?>
    <style>
        .sba-wrap{max-width:1400px;width:100%;margin-top:15px;box-sizing:border-box;padding:0 15px}
        .sba-card{background:#fff;padding:20px;border-radius:12px;margin-bottom:20px;box-shadow:0 4px 15px rgba(0,0,0,0.05);box-sizing:border-box;width:100%;overflow-x:hidden;border:1px solid #eef0f4}
        .sba-card h3{margin-top:0;font-size:15px;line-height:1.4}
        .sba-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:20px;align-items:start}
        .sba-grid > *{min-width:0}
        .sba-col-stack{display:flex;flex-direction:column;min-width:0}
        .sba-scroll-x{width:100%;max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch;border:1px solid #eee;border-radius:8px}
        .sba-table{width:100%;border-collapse:collapse;table-layout:auto}
        .sba-table th,.sba-table td{text-align:left;padding:11px 10px;border-bottom:1px solid #f2f4f7;font-size:13px;background:#fff;color:#333;vertical-align:middle}
        .sba-table thead th{background:#f8f9fb;font-weight:600;position:sticky;top:0;z-index:2;border-bottom:1px solid #e5e7eb;white-space:nowrap}
        .sba-td-nowrap,.sba-td-rank,.sba-td-count{white-space:nowrap}
        .sba-td-ip{min-width:155px}
        .sba-ip-code{display:inline-block;font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:12px;background:#f3f4f6;padding:2px 6px;border-radius:4px;word-break:normal;overflow-wrap:anywhere;line-height:1.4}
        .sba-ip-filter-link{cursor:pointer;transition:background .15s}
        .sba-ip-filter-link:hover{background:#dceeff;color:#0a4b78}
        .sba-sub-geo{font-size:11px;color:#777;margin-top:3px;line-height:1.35}
        .sba-op-group{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}
        .sba-audit-table{table-layout:fixed;min-width:440px}
        .sba-audit-table th,.sba-audit-table td{white-space:nowrap}
        .sba-audit-table th:nth-child(1){width:26%}
        .sba-audit-table th:nth-child(2){width:18%}
        .sba-audit-table th:nth-child(3){width:18%}
        .sba-audit-table th:nth-child(4){width:20%}
        .sba-audit-table th:nth-child(5){width:18%}
        .sba-track-table{min-width:740px}
        .col-time{width:76px}
        .col-ip{width:190px}
        .col-geo{width:170px}
        .col-pv{width:60px}
        .sba-blocked-table{min-width:680px}
        .sba-blocked-table th:first-child,.sba-blocked-table td:first-child{width:105px}
        .sba-blocked-table th:nth-child(2),.sba-blocked-table td:nth-child(2){width:200px}
        .sba-blocked-table th:last-child,.sba-blocked-table td:last-child{width:130px}
        .sba-threat-table{min-width:780px}
        .sba-threat-table th:nth-child(1){width:64px}
        .sba-threat-table th:nth-child(2){width:200px}
        .sba-threat-table th:nth-child(4){width:95px}
        .sba-threat-table th:nth-child(5){width:155px}
        .sba-threat-table th:nth-child(6){width:140px}
        .sba-ban-table{min-width:520px}
        .sba-lock-table{min-width:640px}
        .sba-cell-wrap{white-space:normal;word-break:break-all;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.45;font-size:12px}
        .stat-val{font-size:26px;font-weight:700;display:block;margin-top:6px;line-height:1.2}
        .stats-row{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:20px}
        .stats-row .sba-card{min-width:0;margin-bottom:0}
        .chart-container{width:100%;height:260px;position:relative}
        .chart-container canvas{max-width:100%;width:100% !important;height:260px !important}
        .sba-card-header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px}
        .sba-card-header h3{margin:0}
        .sba-toolbar{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
        .sba-date-input,.sba-search-input,.sba-select-sm{height:30px;border-radius:4px;border:1px solid #c3c4c7;padding:0 8px;font-size:12px;line-height:1;margin:0;box-sizing:border-box;background:#fff}
        .sba-search-input{width:180px}
        .sba-pager{margin-top:14px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
        .sba-pager-controls{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
        .sba-jump-input{width:56px;height:30px;text-align:center;border:1px solid #c3c4c7;border-radius:4px;padding:0 4px;font-size:12px}
        .sba-badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;line-height:1.4;white-space:nowrap}
        .sba-badge-danger{background:#fdecea;color:#d63638}
        .sba-badge-ok{background:#e7f7ed;color:#1e8e3e}
        .sba-badge-info{background:#e8f3ff;color:#2271b1}
        .sba-diag-box{background:#f6f7f7;border:1px solid #dcdcde;border-radius:8px;padding:10px 12px;margin-top:8px;font-size:12px;line-height:1.7;word-break:break-all}
        .sba-copy-pill{display:inline-flex;align-items:center;flex-wrap:wrap;gap:6px;background:#f0f6fc;border:1px solid #c5d9ed;border-radius:6px;padding:3px 8px;font-size:12px;cursor:pointer;max-width:100%;white-space:normal;word-break:break-all;overflow-wrap:anywhere;box-sizing:border-box}
        .sba-copy-pill code{white-space:normal;word-break:break-all;overflow-wrap:anywhere;max-width:100%}
        .sba-copy-pill:hover{background:#e1effa}
        #sba-whitelist-me-btn{white-space:normal;height:auto;line-height:1.45;padding:5px 10px;max-width:100%;word-break:break-all;text-align:left}
        .sba-reason-list{display:flex;flex-direction:column;gap:10px}
        .sba-reason-item{display:flex;flex-direction:column;gap:4px}
        .sba-reason-meta{display:flex;justify-content:space-between;gap:10px;font-size:12px}
        .sba-reason-bar-bg{height:8px;background:#f0f2f5;border-radius:4px;overflow:hidden}
        .sba-reason-bar{height:100%;background:linear-gradient(90deg,#f56c6c,#d63638);border-radius:4px}
        .sba-env-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}
        .sba-env-item{background:#f8f9fb;border:1px solid #eaedf2;border-radius:8px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:10px;font-size:13px}
        .sba-env-item-full{grid-column:1 / -1}
        .sba-env-label{color:#555;font-weight:500;white-space:nowrap;flex-shrink:0}
        .sba-env-val{font-weight:600;text-align:right;word-break:break-word}
        .sba-wrap input[type="text"],.sba-wrap input[type="url"],.sba-wrap input[type="email"],.sba-wrap input[type="password"],.sba-wrap input[type="file"],.sba-wrap select,.sba-wrap textarea{max-width:100%;box-sizing:border-box}
        #sba-toast-container{position:fixed;top:44px;right:20px;z-index:100000;display:flex;flex-direction:column;gap:8px;max-width:360px;pointer-events:none}
        .sba-toast{background:#1d2327;color:#fff;padding:10px 14px;border-radius:8px;font-size:13px;line-height:1.45;box-shadow:0 6px 20px rgba(0,0,0,.22);opacity:0;transform:translateY(-8px);transition:all .22s ease;pointer-events:auto;border-left:4px solid #2271b1}
        .sba-toast.show{opacity:1;transform:translateY(0)}
        .sba-toast-success{border-left-color:#46b450}
        .sba-toast-error{border-left-color:#d63638}
        @media (max-width:1080px){.sba-grid{grid-template-columns:minmax(0,1fr)}.stats-row{grid-template-columns:repeat(2,1fr)}}
        @media (max-width:782px){
            .sba-wrap{margin:8px 0 0 0 !important;padding:0 10px !important;width:100% !important;max-width:100% !important;overflow-x:hidden}
            .sba-card{padding:14px 12px;border-radius:10px;margin-bottom:14px;min-width:0;max-width:100%}
            .stats-row{grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:14px}
            .stats-row .sba-card{padding:12px 10px}
            .stats-row .sba-card > div{font-size:12px;color:#555}
            .stat-val{font-size:22px;margin-top:4px}
            .sba-card-header{flex-direction:column;align-items:stretch;gap:8px}
            .sba-toolbar{width:100%}
            .sba-toolbar .sba-search-input,.sba-toolbar .sba-date-input,.sba-toolbar .sba-select-sm{flex:1 1 130px;min-width:0;height:36px;font-size:14px}
            .sba-toolbar .button,.sba-pager-controls .button{min-height:36px;line-height:34px;padding:0 12px}
            .sba-pager{flex-direction:column;align-items:stretch;gap:8px}
            .sba-pager-controls{justify-content:center}
            .sba-jump-input{height:34px;font-size:14px}
            /* 移动端卡片化数据表格：彻底告别 IP 竖排单字符挤压与左右拖动烦恼 */
            .sba-mobile-cards{border:none !important;overflow-x:visible !important;border-radius:0 !important}
            .sba-card-table{min-width:0 !important;width:100% !important;display:block}
            .sba-card-table thead{display:none}
            .sba-card-table tbody{display:flex;flex-direction:column;gap:10px;width:100%}
            .sba-card-table tr:not(.sba-empty-row){display:block;background:#fcfcfd;border:1px solid #e5e7eb;border-radius:10px;padding:10px 12px;box-shadow:0 1px 3px rgba(0,0,0,0.04)}
            .sba-card-table tr.sba-empty-row{display:block;width:100%}
            .sba-card-table tr.sba-empty-row td{display:block;width:100%;padding:18px 8px;border:none;background:transparent}
            .sba-card-table tr:not(.sba-empty-row) td{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:6px 0;border-bottom:1px dashed #eceef2;width:auto !important;min-width:0 !important;white-space:normal;background:transparent;font-size:13px;text-align:right}
            .sba-card-table tr:not(.sba-empty-row) td:first-child{padding-top:2px}
            .sba-card-table tr:not(.sba-empty-row) td:last-child{border-bottom:none;padding-bottom:2px;align-items:center}
            .sba-card-table tr:not(.sba-empty-row) td::before{content:attr(data-label);flex:0 0 auto;font-size:12px;color:#6b7280;font-weight:500;text-align:left;padding-top:2px}
            .sba-card-table .sba-td-ip{flex-wrap:wrap;justify-content:flex-end}
            .sba-card-table .sba-ip-code{max-width:100%;white-space:normal;word-break:break-all;font-size:12px}
            .sba-card-table .sba-sub-geo{width:100%;text-align:right}
            .sba-card-table .sba-cell-wrap{-webkit-line-clamp:unset;display:block;overflow:visible;text-align:right;flex:1;min-width:0}
            .sba-card-table .sba-td-actions .button{min-height:32px;line-height:30px;padding:0 12px}
            /* 设置页与表单手机端防缩放与防溢出（完整兜底 IPv6 长按钮、长选项 select 与应急链接） */
            .sba-wrap .form-table,.sba-wrap .form-table tbody,.sba-wrap .form-table tr,.sba-wrap .form-table th,.sba-wrap .form-table td{display:block;width:100% !important;max-width:100% !important;min-width:0;box-sizing:border-box;padding-left:0;padding-right:0}
            .sba-wrap .form-table th{padding-top:8px;padding-bottom:4px;font-size:13px}
            .sba-wrap .form-table td{padding-top:4px;padding-bottom:8px;margin-bottom:6px}
            .sba-wrap .form-table td p,.sba-wrap .form-table td small,.sba-wrap .form-table td label,.sba-wrap .form-table td div{max-width:100%;box-sizing:border-box;overflow-wrap:anywhere;word-break:break-word}
            .sba-wrap .form-table .button{white-space:normal !important;height:auto !important;line-height:1.45 !important;padding:7px 12px !important;max-width:100%;word-break:break-all;text-align:left}
            .sba-wrap input[type="text"],.sba-wrap input[type="url"],.sba-wrap input[type="email"],.sba-wrap input[type="password"],.sba-wrap input[type="file"],.sba-wrap select,.sba-wrap textarea{width:100% !important;max-width:100% !important;min-width:0;font-size:16px}
            .sba-wrap input[type="number"]{font-size:16px;max-width:100%}
            .sba-wrap input[type="number"].small-text{width:100px !important}
            .sba-env-grid{grid-template-columns:minmax(0,1fr)}
            .sba-env-item{flex-wrap:wrap}
            #sba-toast-container{top:auto;bottom:16px;left:12px;right:12px;max-width:none}
        }
    </style>
    <script>
    window.sbaToast = function(msg, type) {
        var box = document.getElementById('sba-toast-container');
        if (!box) {
            box = document.createElement('div');
            box.id = 'sba-toast-container';
            document.body.appendChild(box);
        }
        var el = document.createElement('div');
        el.className = 'sba-toast ' + (type === 'error' ? 'sba-toast-error' : 'sba-toast-success');
        el.textContent = msg || '';
        box.appendChild(el);
        requestAnimationFrame(function() { el.classList.add('show'); });
        setTimeout(function() {
            el.classList.remove('show');
            setTimeout(function() { if (el.parentNode) el.parentNode.removeChild(el); }, 250);
        }, 3200);
    };
    </script>
    <?php
}

// ==================== WordPress 后台首页概览小工具 ====================
add_action('wp_dashboard_setup', 'sba_register_dashboard_widget');
function sba_register_dashboard_widget() {
    if (!current_user_can('manage_options')) return;
    wp_add_dashboard_widget('sba_overview_widget', __('🛡️ SBA 站点安全与流量概览', SBA_TEXT_DOMAIN), 'sba_render_dashboard_widget');
}
function sba_render_dashboard_widget() {
    $today = current_time('Y-m-d');
    $online = sba_get_online_count();
    $uv = sba_get_uv($today);
    $pv = sba_get_pv($today);
    $blocked = sba_get_blocked($today);
    $ban_cnt = count((array)get_option('sba_permanent_ban_list', []));
    ?>
    <div style="display:grid;grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:12px;">
        <div style="background:#f6f7f7;padding:10px;border-radius:8px;border-left:3px solid #46b450;">
            <div style="font-size:12px;color:#666;"><?php esc_html_e('5分钟在线', SBA_TEXT_DOMAIN); ?></div>
            <strong style="font-size:20px;color:#46b450;"><?php echo number_format($online); ?></strong>
        </div>
        <div style="background:#f6f7f7;padding:10px;border-radius:8px;border-left:3px solid #2271b1;">
            <div style="font-size:12px;color:#666;"><?php esc_html_e('今日 UV / PV', SBA_TEXT_DOMAIN); ?></div>
            <strong style="font-size:18px;color:#2271b1;"><?php echo number_format($uv); ?> / <?php echo number_format($pv); ?></strong>
        </div>
        <div style="background:#f6f7f7;padding:10px;border-radius:8px;border-left:3px solid #d63638;">
            <div style="font-size:12px;color:#666;"><?php esc_html_e('今日拦截', SBA_TEXT_DOMAIN); ?></div>
            <strong style="font-size:20px;color:#d63638;"><?php echo number_format($blocked); ?></strong>
        </div>
        <div style="background:#f6f7f7;padding:10px;border-radius:8px;border-left:3px solid #50575e;">
            <div style="font-size:12px;color:#666;"><?php esc_html_e('永久封禁 IP', SBA_TEXT_DOMAIN); ?></div>
            <strong style="font-size:20px;color:#1d2327;"><?php echo number_format($ban_cnt); ?></strong>
        </div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <a href="<?php echo esc_url(admin_url('admin.php?page=sba_audit')); ?>" class="button button-primary button-small"><?php esc_html_e('进入审计面板', SBA_TEXT_DOMAIN); ?></a>
        <a href="<?php echo esc_url(admin_url('admin.php?page=sba_threat_ranking')); ?>" class="button button-small"><?php esc_html_e('威胁排行榜', SBA_TEXT_DOMAIN); ?></a>
        <a href="<?php echo esc_url(admin_url('admin.php?page=sba_settings')); ?>" class="button button-small"><?php esc_html_e('防御设置', SBA_TEXT_DOMAIN); ?></a>
    </div>
    <?php
}

// ==================== Dashboard 页面 ====================
function sba_audit_dashboard() {
    if (!current_user_can('manage_options')) wp_die(esc_html__('权限不足', SBA_TEXT_DOMAIN));
    global $wpdb;

    $today = current_time('Y-m-d');
    if (sba_acquire_flush_lock($today)) {
        try {
            sba_flush_all_buffers($today);
        } finally {
            sba_release_flush_lock($today);
        }
    }
    sba_flush_block_buffers();

    // 统一使用 WP 本地时区计算 5 分钟在线人数（刷盘后强制刷新缓存）
    $online = sba_get_online_count(true);

    // 单次批量聚合查询获取 30 天趋势，直接复用渲染图表与详表（原 180+ 次查询降至 3 次）
    $trend = sba_get_trend_data(30, true);
    $today_idx = count($trend['labels']) - 1;
    $today_uv      = $today_idx >= 0 ? (int)$trend['uv'][$today_idx] : 0;
    $today_pv      = $today_idx >= 0 ? (int)$trend['pv'][$today_idx] : 0;
    $today_blocked = $today_idx >= 0 ? (int)$trend['blocked'][$today_idx] : 0;

    // 近 7 天 Top 6 拦截原因分布（带 5 分钟缓存，避免百万级大表高频重复分组扫描）
    $top_reasons = null;
    if (sba_has_ram_cache()) {
        $cached_reasons = sba_ram_get('top_reasons_7d', $rfound);
        if ($rfound && is_array($cached_reasons)) $top_reasons = $cached_reasons;
    } else {
        $cached_reasons = get_transient('sba_top_reasons_7d');
        if (is_array($cached_reasons)) $top_reasons = $cached_reasons;
    }
    if ($top_reasons === null) {
        $cutoff_7d = wp_date('Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS);
        $top_reasons = $wpdb->get_results($wpdb->prepare(
            "SELECT reason, COUNT(*) AS cnt
             FROM {$wpdb->prefix}sba_blocked_log
             WHERE block_time >= %s
             GROUP BY reason
             ORDER BY cnt DESC
             LIMIT 6",
            $cutoff_7d
        ));
        if (!is_array($top_reasons)) $top_reasons = [];
        if (sba_has_ram_cache()) sba_ram_set('top_reasons_7d', $top_reasons, 300);
        else set_transient('sba_top_reasons_7d', $top_reasons, 300);
    }
    $max_reason_cnt = (!empty($top_reasons)) ? max(1, (int)$top_reasons[0]->cnt) : 1;

    $admin_nonce  = wp_create_nonce('sba_admin_action');
    $export_base  = admin_url('admin-post.php?action=sba_export_blocked_logs&sba_nonce=' . wp_create_nonce('sba_export_action'));
    ?>
    <div class="wrap sba-wrap">
        <h2 style="margin-bottom:15px;"><?php echo esc_html(sprintf(__('🚀 SBA 站点行为监控 v%s', SBA_TEXT_DOMAIN), SBA_VERSION)); ?></h2>
        <div class="stats-row">
            <div class="sba-card" style="border-left:4px solid #46b450;">
                <div><?php esc_html_e('当前在线 (5分钟内)', SBA_TEXT_DOMAIN); ?></div>
                <span class="stat-val" style="color:#46b450;"><?php echo number_format($online); ?></span>
            </div>
            <div class="sba-card" style="border-left:4px solid #2271b1;">
                <div><?php echo esc_html(sprintf(__('今日 (%s) UV', SBA_TEXT_DOMAIN), $today)); ?></div>
                <span class="stat-val" style="color:#2271b1;"><?php echo number_format($today_uv); ?></span>
            </div>
            <div class="sba-card" style="border-left:4px solid #4fc3f7;">
                <div><?php echo esc_html(sprintf(__('今日 (%s) PV', SBA_TEXT_DOMAIN), $today)); ?></div>
                <span class="stat-val" style="color:#4fc3f7;"><?php echo number_format($today_pv); ?></span>
            </div>
            <div class="sba-card" style="border-left:4px solid #d63638;">
                <div><?php echo esc_html(sprintf(__('今日 (%s) 拦截', SBA_TEXT_DOMAIN), $today)); ?></div>
                <span class="stat-val" style="color:#d63638;"><?php echo number_format($today_blocked); ?></span>
            </div>
        </div>

        <div class="sba-grid">
            <div class="sba-card">
                <h3><?php esc_html_e('📈 30天访问趋势', SBA_TEXT_DOMAIN); ?></h3>
                <div class="chart-container" id="sba-chart-wrap"><canvas id="sbaChart"></canvas></div>
            </div>
            <div class="sba-card">
                <h3><?php esc_html_e('📊 30天审计详表', SBA_TEXT_DOMAIN); ?></h3>
                <div class="sba-scroll-x" style="height:260px;">
                    <table class="sba-table sba-audit-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e('日期', SBA_TEXT_DOMAIN); ?></th>
                                <th><?php esc_html_e('UV (人)', SBA_TEXT_DOMAIN); ?></th>
                                <th><?php esc_html_e('PV (次)', SBA_TEXT_DOMAIN); ?></th>
                                <th><?php esc_html_e('拦截 (次)', SBA_TEXT_DOMAIN); ?></th>
                                <th><?php esc_html_e('深度', SBA_TEXT_DOMAIN); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php for ($i = $today_idx; $i >= 0; $i--):
                                $d = $trend['labels'][$i];
                                $u = (int)$trend['uv'][$i];
                                $p = (int)$trend['pv'][$i];
                                $b = (int)$trend['blocked'][$i];
                            ?>
                            <tr>
                                <td><b><?php echo esc_html($d); ?></b></td>
                                <td><?php echo number_format($u); ?></td>
                                <td><?php echo number_format($p); ?></td>
                                <td style="color:#d63638;"><?php echo number_format($b); ?></td>
                                <td><code><?php echo ($u > 0) ? esc_html((string)round($p / $u, 1)) : '0'; ?></code></td>
                            </tr>
                            <?php endfor; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <?php if (!empty($top_reasons)): ?>
        <div class="sba-card">
            <div class="sba-card-header">
                <h3><?php esc_html_e('🛡️ 近 7 天攻击类型分布 (Top 6)', SBA_TEXT_DOMAIN); ?></h3>
                <small style="color:#666;"><?php esc_html_e('快速识别站点主要面临的威胁类型', SBA_TEXT_DOMAIN); ?></small>
            </div>
            <div class="sba-reason-list">
                <?php foreach ($top_reasons as $tr):
                    $pct = max(3, (int)round(((int)$tr->cnt / $max_reason_cnt) * 100));
                ?>
                <div class="sba-reason-item">
                    <div class="sba-reason-meta">
                        <span style="word-break:break-all;"><?php echo esc_html($tr->reason); ?></span>
                        <strong style="color:#d63638;white-space:nowrap;"><?php echo number_format((int)$tr->cnt); ?> <?php esc_html_e('次', SBA_TEXT_DOMAIN); ?></strong>
                    </div>
                    <div class="sba-reason-bar-bg"><div class="sba-reason-bar" style="width:<?php echo $pct; ?>%;"></div></div>
                </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

        <div class="sba-card">
            <div class="sba-card-header">
                <h3><?php esc_html_e('👣 访客轨迹', SBA_TEXT_DOMAIN); ?> (<span id="track-date-label"><?php echo esc_html($today); ?></span>)</h3>
                <div class="sba-toolbar">
                    <input type="text" id="sba-track-search" class="sba-search-input" placeholder="<?php esc_attr_e('搜索 IP 或路径...', SBA_TEXT_DOMAIN); ?>">
                    <input type="date" id="sba-track-date" class="sba-date-input" value="<?php echo esc_attr($today); ?>" max="<?php echo esc_attr($today); ?>">
                    <button type="button" id="sba-track-refresh" class="button button-small"><?php esc_html_e('🔄 刷新', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
            <div class="sba-scroll-x sba-mobile-cards">
                <table class="sba-table sba-card-table sba-track-table">
                    <thead>
                        <tr>
                            <th class="col-time"><?php esc_html_e('时间', SBA_TEXT_DOMAIN); ?></th>
                            <th class="col-ip"><?php esc_html_e('IP', SBA_TEXT_DOMAIN); ?></th>
                            <th class="col-geo"><?php esc_html_e('归属地', SBA_TEXT_DOMAIN); ?></th>
                            <th class="col-url"><?php esc_html_e('访问路径', SBA_TEXT_DOMAIN); ?></th>
                            <th class="col-pv"><?php esc_html_e('PV', SBA_TEXT_DOMAIN); ?></th>
                        </tr>
                    </thead>
                    <tbody id="track-body"><tr class="sba-empty-row"><td colspan="5" style="text-align:center;"><?php esc_html_e('加载中...', SBA_TEXT_DOMAIN); ?></td></tr></tbody>
                </table>
            </div>
            <div class="sba-pager">
                <div><?php esc_html_e('总记录:', SBA_TEXT_DOMAIN); ?> <b id="total-rows">0</b></div>
                <div class="sba-pager-controls">
                    <button type="button" id="prev-page" class="button" disabled><?php esc_html_e('◀ 上页', SBA_TEXT_DOMAIN); ?></button>
                    <span><?php esc_html_e('第', SBA_TEXT_DOMAIN); ?> <b id="current-page">1</b> / <b id="total-pages">1</b> <?php esc_html_e('页', SBA_TEXT_DOMAIN); ?></span>
                    <button type="button" id="next-page" class="button" disabled><?php esc_html_e('下页 ▶', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
        </div>

        <div class="sba-card" style="border-top:3px solid #d63638;">
            <div class="sba-card-header">
                <h3><?php esc_html_e('🚫 拦截日志', SBA_TEXT_DOMAIN); ?> (<span id="blocked-date-label"><?php echo esc_html($today); ?></span>)</h3>
                <div class="sba-toolbar">
                    <input type="text" id="sba-blocked-search" class="sba-search-input" placeholder="<?php esc_attr_e('搜索 IP / 原因 / 路径...', SBA_TEXT_DOMAIN); ?>">
                    <input type="date" id="sba-export-date" class="sba-date-input" value="<?php echo esc_attr($today); ?>" max="<?php echo esc_attr($today); ?>">
                    <button type="button" id="sba-blocked-refresh" class="button button-small"><?php esc_html_e('🔄 刷新', SBA_TEXT_DOMAIN); ?></button>
                    <a href="javascript:void(0);" id="sba-export-btn" class="button button-small"><?php esc_html_e('📥 导出 CSV', SBA_TEXT_DOMAIN); ?></a>
                </div>
            </div>
            <div class="sba-scroll-x sba-mobile-cards">
                <table class="sba-table sba-card-table sba-blocked-table">
                    <thead>
                        <tr>
                            <th><?php esc_html_e('时间', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('拦截 IP / 归属地', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('原因与目标', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('操作', SBA_TEXT_DOMAIN); ?></th>
                        </tr>
                    </thead>
                    <tbody id="blocked-log-body"><tr class="sba-empty-row"><td colspan="4" style="text-align:center;"><?php esc_html_e('加载中...', SBA_TEXT_DOMAIN); ?></td></tr></tbody>
                </table>
            </div>
            <div class="sba-pager">
                <div><?php esc_html_e('总记录:', SBA_TEXT_DOMAIN); ?> <b id="blocked-total-rows">0</b></div>
                <div class="sba-pager-controls">
                    <button type="button" id="blocked-prev-page" class="button" disabled><?php esc_html_e('◀ 上页', SBA_TEXT_DOMAIN); ?></button>
                    <span><?php esc_html_e('第', SBA_TEXT_DOMAIN); ?> <b id="blocked-current-page">1</b> / <b id="blocked-total-pages">1</b> <?php esc_html_e('页', SBA_TEXT_DOMAIN); ?></span>
                    <button type="button" id="blocked-next-page" class="button" disabled><?php esc_html_e('下页 ▶', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js" defer></script>
    <script>
    document.addEventListener('DOMContentLoaded', function() {
        var sbaNonce = <?php echo wp_json_encode($admin_nonce); ?>;
        var trendData = <?php echo wp_json_encode($trend); ?>;
        var i18n = {
            blocked: <?php echo wp_json_encode(__('拦截', SBA_TEXT_DOMAIN)); ?>,
            loadFailed: <?php echo wp_json_encode(__('加载失败，请刷新页面重试', SBA_TEXT_DOMAIN)); ?>,
            pickDate: <?php echo wp_json_encode(__('请先选择日期', SBA_TEXT_DOMAIN)); ?>,
            banConfirm: <?php echo wp_json_encode(__('确定要永久封禁该 IP 吗？', SBA_TEXT_DOMAIN)); ?>,
            wlConfirm: <?php echo wp_json_encode(__('确定要将该 IP 加入白名单并解除所有拦截吗？', SBA_TEXT_DOMAIN)); ?>,
            banFailed: <?php echo wp_json_encode(__('封禁请求失败', SBA_TEXT_DOMAIN)); ?>,
            wlFailed: <?php echo wp_json_encode(__('加白请求失败', SBA_TEXT_DOMAIN)); ?>
        };

        // 零依赖 SVG 折线图兜底（当 Chart.js CDN 无法访问时自动切换，绝不阻塞页面其余逻辑）
        function renderSvgFallback(container, data) {
            var w = Math.max(360, container.clientWidth || 600), h = 250, pad = 32;
            var allVals = data.uv.concat(data.pv, data.blocked);
            var maxVal = Math.max.apply(null, allVals.concat([1]));
            var n = data.labels.length;
            function pathFor(arr) {
                return arr.map(function(v, i) {
                    var x = pad + (n > 1 ? (i * (w - pad * 2) / (n - 1)) : 0);
                    var y = h - pad - (v / maxVal) * (h - pad * 2);
                    return (i === 0 ? 'M' : 'L') + x.toFixed(1) + ',' + y.toFixed(1);
                }).join(' ');
            }
            var svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" style="width:100%;height:100%">'
                + '<line x1="' + pad + '" y1="' + (h - pad) + '" x2="' + (w - pad) + '" y2="' + (h - pad) + '" stroke="#e5e7eb"/>'
                + '<line x1="' + pad + '" y1="' + pad + '" x2="' + pad + '" y2="' + (h - pad) + '" stroke="#e5e7eb"/>'
                + '<path d="' + pathFor(data.pv) + '" fill="none" stroke="#4fc3f7" stroke-width="2"/>'
                + '<path d="' + pathFor(data.uv) + '" fill="none" stroke="#2271b1" stroke-width="2"/>'
                + '<path d="' + pathFor(data.blocked) + '" fill="none" stroke="#d63638" stroke-width="2" stroke-dasharray="5,4"/>'
                + '<text x="' + pad + '" y="18" font-size="11" fill="#666">UV · PV · ' + i18n.blocked + ' | Max: ' + maxVal + '</text>'
                + '<text x="' + pad + '" y="' + (h - 10) + '" font-size="10" fill="#888">' + (data.labels[0] || '') + '</text>'
                + '<text x="' + (w - pad - 62) + '" y="' + (h - 10) + '" font-size="10" fill="#888">' + (data.labels[n - 1] || '') + '</text>'
                + '</svg>';
            container.innerHTML = svg;
        }

        try {
            var canvas = document.getElementById('sbaChart');
            if (typeof Chart !== 'undefined' && canvas) {
                new Chart(canvas.getContext('2d'), {
                    type: 'line',
                    data: {
                        labels: trendData.labels,
                        datasets: [
                            { label: 'UV', data: trendData.uv, borderColor: '#2271b1', backgroundColor: 'rgba(34,113,177,0.1)', fill: true, tension: 0.25 },
                            { label: 'PV', data: trendData.pv, borderColor: '#4fc3f7', backgroundColor: 'rgba(79,195,247,0.1)', fill: true, tension: 0.25 },
                            { label: i18n.blocked, data: trendData.blocked, borderColor: '#d63638', backgroundColor: 'rgba(214,54,56,0.1)', borderDash: [5, 5], fill: true, tension: 0.25 }
                        ]
                    },
                    options: {
                        maintainAspectRatio: false,
                        responsive: true,
                        interaction: { intersect: false, mode: 'index' },
                        scales: { y: { beginAtZero: true } }
                    }
                });
            } else {
                renderSvgFallback(document.getElementById('sba-chart-wrap'), trendData);
            }
        } catch (err) {
            renderSvgFallback(document.getElementById('sba-chart-wrap'), trendData);
        }

        var curP = 1, maxP = 1, trackTimer = null;
        function loadTracks(p) {
            var dateVal = document.getElementById('sba-track-date').value;
            var searchVal = document.getElementById('sba-track-search').value.trim();
            fetch(ajaxurl, {
                method: 'POST',
                body: new URLSearchParams({ action: 'sba_load_tracks', page: p, date: dateVal, search: searchVal, _ajax_nonce: sbaNonce })
            }).then(function(r) { return r.json(); }).then(function(res) {
                if (res && res.success) {
                    document.getElementById('track-body').innerHTML = res.data.html;
                    document.getElementById('track-date-label').innerText = res.data.date;
                    curP = p;
                    maxP = Math.max(1, parseInt(res.data.pages, 10) || 1);
                    document.getElementById('prev-page').disabled = (curP <= 1);
                    document.getElementById('next-page').disabled = (curP >= maxP);
                    document.getElementById('current-page').innerText = curP;
                    document.getElementById('total-pages').innerText = maxP;
                    document.getElementById('total-rows').innerText = res.data.total;
                } else {
                    document.getElementById('track-body').innerHTML = '<tr class="sba-empty-row"><td colspan="5" style="color:#d63638;text-align:center;">' + i18n.loadFailed + '</td></tr>';
                }
            }).catch(function() {
                document.getElementById('track-body').innerHTML = '<tr class="sba-empty-row"><td colspan="5" style="color:#d63638;text-align:center;">' + i18n.loadFailed + '</td></tr>';
            });
        }
        document.getElementById('prev-page').onclick = function() { if (curP > 1) loadTracks(curP - 1); };
        document.getElementById('next-page').onclick = function() { if (curP < maxP) loadTracks(curP + 1); };
        document.getElementById('sba-track-date').onchange = function() { loadTracks(1); };
        document.getElementById('sba-track-refresh').onclick = function() { loadTracks(curP); };
        document.getElementById('sba-track-search').addEventListener('input', function() {
            clearTimeout(trackTimer);
            trackTimer = setTimeout(function() { loadTracks(1); }, 350);
        });
        loadTracks(1);

        var blockedCurPage = 1, blockedMaxPages = 1, blockedTimer = null;
        function loadBlockedLogs(p) {
            var dateVal = document.getElementById('sba-export-date').value;
            var searchVal = document.getElementById('sba-blocked-search').value.trim();
            fetch(ajaxurl, {
                method: 'POST',
                body: new URLSearchParams({ action: 'sba_load_blocked_logs', page: p, date: dateVal, search: searchVal, _ajax_nonce: sbaNonce })
            }).then(function(r) { return r.json(); }).then(function(res) {
                if (res && res.success) {
                    document.getElementById('blocked-log-body').innerHTML = res.data.html;
                    document.getElementById('blocked-date-label').innerText = res.data.date;
                    blockedCurPage = p;
                    blockedMaxPages = Math.max(1, parseInt(res.data.pages, 10) || 1);
                    document.getElementById('blocked-prev-page').disabled = (blockedCurPage <= 1);
                    document.getElementById('blocked-next-page').disabled = (blockedCurPage >= blockedMaxPages);
                    document.getElementById('blocked-current-page').innerText = blockedCurPage;
                    document.getElementById('blocked-total-pages').innerText = blockedMaxPages;
                    document.getElementById('blocked-total-rows').innerText = res.data.total;
                } else {
                    document.getElementById('blocked-log-body').innerHTML = '<tr class="sba-empty-row"><td colspan="4" style="color:#d63638;text-align:center;">' + i18n.loadFailed + '</td></tr>';
                }
            }).catch(function() {
                document.getElementById('blocked-log-body').innerHTML = '<tr class="sba-empty-row"><td colspan="4" style="color:#d63638;text-align:center;">' + i18n.loadFailed + '</td></tr>';
            });
        }
        document.getElementById('blocked-prev-page').onclick = function() { if (blockedCurPage > 1) loadBlockedLogs(blockedCurPage - 1); };
        document.getElementById('blocked-next-page').onclick = function() { if (blockedCurPage < blockedMaxPages) loadBlockedLogs(blockedCurPage + 1); };
        document.getElementById('sba-export-date').onchange = function() { loadBlockedLogs(1); };
        document.getElementById('sba-blocked-refresh').onclick = function() { loadBlockedLogs(blockedCurPage); };
        document.getElementById('sba-blocked-search').addEventListener('input', function() {
            clearTimeout(blockedTimer);
            blockedTimer = setTimeout(function() { loadBlockedLogs(1); }, 350);
        });
        loadBlockedLogs(1);

        document.getElementById('blocked-log-body').addEventListener('click', function(e) {
            var ipLink = e.target.closest('.sba-ip-filter-link');
            if (ipLink) {
                var targetIp = ipLink.getAttribute('data-ip') || '';
                var searchInput = document.getElementById('sba-blocked-search');
                searchInput.value = (searchInput.value === targetIp) ? '' : targetIp;
                loadBlockedLogs(1);
                return;
            }
            var banBtn = e.target.closest('.sba-quick-ban-btn');
            if (banBtn) {
                var ip = banBtn.getAttribute('data-ip');
                if (!confirm(i18n.banConfirm + ' ' + ip)) return;
                banBtn.disabled = true;
                fetch(ajaxurl, {
                    method: 'POST',
                    body: new URLSearchParams({ action: 'sba_ban_ip', ip: ip, _ajax_nonce: sbaNonce })
                }).then(function(r) { return r.json(); }).then(function(res) {
                    if (res && res.success) {
                        sbaToast(res.data.message, 'success');
                        loadBlockedLogs(blockedCurPage);
                    } else {
                        sbaToast((res && res.data) ? res.data : i18n.banFailed, 'error');
                        banBtn.disabled = false;
                    }
                }).catch(function() {
                    sbaToast(i18n.banFailed, 'error');
                    banBtn.disabled = false;
                });
                return;
            }
            var wlBtn = e.target.closest('.sba-quick-wl-btn');
            if (wlBtn) {
                var wIp = wlBtn.getAttribute('data-ip');
                if (!confirm(i18n.wlConfirm + ' ' + wIp)) return;
                wlBtn.disabled = true;
                fetch(ajaxurl, {
                    method: 'POST',
                    body: new URLSearchParams({ action: 'sba_whitelist_ip', ip: wIp, _ajax_nonce: sbaNonce })
                }).then(function(r) { return r.json(); }).then(function(res) {
                    if (res && res.success) {
                        sbaToast(res.data.message, 'success');
                        loadBlockedLogs(blockedCurPage);
                    } else {
                        sbaToast((res && res.data) ? res.data : i18n.wlFailed, 'error');
                        wlBtn.disabled = false;
                    }
                }).catch(function() {
                    sbaToast(i18n.wlFailed, 'error');
                    wlBtn.disabled = false;
                });
            }
        });

        document.getElementById('sba-export-btn').onclick = function(e) {
            e.preventDefault();
            var date = document.getElementById('sba-export-date').value;
            var baseUrl = <?php echo wp_json_encode($export_base); ?>;
            if (date) {
                window.location.href = baseUrl + '&target_date=' + encodeURIComponent(date);
            } else {
                sbaToast(i18n.pickDate, 'error');
            }
        };
    });
    </script>
    <?php
}

// ==================== 威胁排行榜与封禁管理页面 ====================
function sba_threat_ranking_page() {
    if (!current_user_can('manage_options')) wp_die(esc_html__('权限不足', SBA_TEXT_DOMAIN));
    $admin_nonce = wp_create_nonce('sba_admin_action');
    ?>
    <div class="wrap sba-wrap">
        <div class="sba-card-header" style="margin-bottom:15px;">
            <h1 style="margin:0;"><?php esc_html_e('🔥 高频威胁排行榜', SBA_TEXT_DOMAIN); ?></h1>
            <button type="button" id="sba-sync-btn" class="button button-secondary"><?php esc_html_e('🔄 同步历史数据并过滤 CF/内网节点', SBA_TEXT_DOMAIN); ?></button>
        </div>

        <div class="sba-card">
            <div class="sba-card-header">
                <div>
                    <h3 style="display:inline-block;margin-right:10px;"><?php esc_html_e('实时统计', SBA_TEXT_DOMAIN); ?></h3>
                    <span style="font-size:13px;color:#666;"><?php esc_html_e('总威胁 IP:', SBA_TEXT_DOMAIN); ?> <b id="sba-threat-total">0</b></span>
                </div>
                <div class="sba-toolbar">
                    <input type="text" id="sba-threat-search" class="sba-search-input" placeholder="<?php esc_attr_e('按 IP 搜索...', SBA_TEXT_DOMAIN); ?>">
                    <select id="sba-threat-filter" class="sba-select-sm">
                        <option value="all"><?php esc_html_e('全部威胁 IP', SBA_TEXT_DOMAIN); ?></option>
                        <option value="banned"><?php esc_html_e('仅看已永久封禁', SBA_TEXT_DOMAIN); ?></option>
                    </select>
                </div>
            </div>
            <div class="sba-scroll-x sba-mobile-cards">
                <table class="sba-table sba-card-table sba-threat-table">
                    <thead>
                        <tr>
                            <th><?php esc_html_e('排名', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('IP 地址', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('归属地', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('拦截次数', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('最后活动', SBA_TEXT_DOMAIN); ?></th>
                            <th><?php esc_html_e('操作', SBA_TEXT_DOMAIN); ?></th>
                        </tr>
                    </thead>
                    <tbody id="threat-ranking-body"><tr class="sba-empty-row"><td colspan="6" style="text-align:center;"><?php esc_html_e('加载中...', SBA_TEXT_DOMAIN); ?></td></tr></tbody>
                </table>
            </div>
            <div class="sba-pager">
                <div class="sba-pager-controls">
                    <button type="button" id="sba-prev-page" class="button" disabled><?php esc_html_e('◀ 上一页', SBA_TEXT_DOMAIN); ?></button>
                    <span><?php esc_html_e('第', SBA_TEXT_DOMAIN); ?> <b id="sba-current-page-num">1</b> / <b id="sba-total-pages-num">1</b> <?php esc_html_e('页', SBA_TEXT_DOMAIN); ?></span>
                    <button type="button" id="sba-next-page" class="button" disabled><?php esc_html_e('下一页 ▶', SBA_TEXT_DOMAIN); ?></button>
                </div>
                <div class="sba-pager-controls">
                    <input type="number" id="sba-jump-page" class="sba-jump-input" min="1" placeholder="<?php esc_attr_e('页码', SBA_TEXT_DOMAIN); ?>">
                    <button type="button" id="sba-jump-btn" class="button button-small"><?php esc_html_e('跳转', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
        </div>

        <div class="sba-card" style="border-top:3px solid #faad14;">
            <div class="sba-card-header">
                <h3><?php esc_html_e('⏳ 登录锁定与临时封禁管理', SBA_TEXT_DOMAIN); ?></h3>
                <div class="sba-toolbar">
                    <input type="text" id="sba-force-unlock-ip" class="sba-search-input" placeholder="<?php esc_attr_e('输入 IP 清除全部封禁...', SBA_TEXT_DOMAIN); ?>">
                    <button type="button" id="sba-force-unlock-btn" class="button button-secondary"><?php esc_html_e('一键全解封', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
            <div id="sba-login-lock-list"><?php echo sba_generate_login_locks_html(); ?></div>
        </div>

        <div class="sba-card" style="border-top:3px solid #333;">
            <div class="sba-card-header">
                <h3><?php esc_html_e('🚫 永久封禁名单', SBA_TEXT_DOMAIN); ?></h3>
                <div class="sba-toolbar">
                    <input type="text" id="sba-manual-ban-ip" class="sba-search-input" style="width:220px;" placeholder="<?php esc_attr_e('输入 IP 或 CIDR (如 1.2.3.4/24)', SBA_TEXT_DOMAIN); ?>">
                    <button type="button" id="sba-manual-ban-btn" class="button button-primary"><?php esc_html_e('添加永久封禁', SBA_TEXT_DOMAIN); ?></button>
                </div>
            </div>
            <div id="sba-permanent-ban-list"><?php echo sba_generate_ban_list_html(); ?></div>
        </div>
    </div>
    <script>
    jQuery(document).ready(function($) {
        var sbaNonce = <?php echo wp_json_encode($admin_nonce); ?>;
        var sba_i18n = {
            loading: <?php echo wp_json_encode(__('加载中...', SBA_TEXT_DOMAIN)); ?>,
            loadFailed: <?php echo wp_json_encode(__('加载失败', SBA_TEXT_DOMAIN)); ?>,
            unknownError: <?php echo wp_json_encode(__('未知错误', SBA_TEXT_DOMAIN)); ?>,
            networkError: <?php echo wp_json_encode(__('网络错误，请刷新页面重试', SBA_TEXT_DOMAIN)); ?>,
            banConfirm: <?php echo wp_json_encode(__('确定要永久封禁该 IP/网段吗？', SBA_TEXT_DOMAIN)); ?>,
            unbanConfirm: <?php echo wp_json_encode(__('确定要解除该 IP 的封禁吗？', SBA_TEXT_DOMAIN)); ?>,
            unlockConfirm: <?php echo wp_json_encode(__('确定要清除该 IP 的全部临时封禁、永久封禁与登录锁定吗？', SBA_TEXT_DOMAIN)); ?>,
            banning: <?php echo wp_json_encode(__('封禁中...', SBA_TEXT_DOMAIN)); ?>,
            unbanning: <?php echo wp_json_encode(__('解封中...', SBA_TEXT_DOMAIN)); ?>,
            banFailed: <?php echo wp_json_encode(__('封禁请求失败', SBA_TEXT_DOMAIN)); ?>,
            unbanFailed: <?php echo wp_json_encode(__('解封请求失败', SBA_TEXT_DOMAIN)); ?>,
            syncFailed: <?php echo wp_json_encode(__('同步请求失败', SBA_TEXT_DOMAIN)); ?>,
            syncing: <?php echo wp_json_encode(__('同步中...', SBA_TEXT_DOMAIN)); ?>,
            syncHistory: <?php echo wp_json_encode(__('🔄 同步历史数据并过滤 CF/内网节点', SBA_TEXT_DOMAIN)); ?>,
            enterIp: <?php echo wp_json_encode(__('请输入有效的 IP 或 CIDR 地址', SBA_TEXT_DOMAIN)); ?>
        };

        var currentPage = 1, totalPages = 1, isLoading = false, searchTimer = null;
        function loadThreatRanking(page) {
            if (isLoading) return;
            isLoading = true;
            var search = $.trim($('#sba-threat-search').val());
            var filter = $('#sba-threat-filter').val();
            $('#threat-ranking-body').html('<tr class="sba-empty-row"><td colspan="6" style="text-align:center;">' + sba_i18n.loading + '</td></tr>');
            $.ajax({
                url: ajaxurl,
                type: 'POST',
                data: { action: 'sba_get_threat_ranking', page: page, search: search, filter: filter, _ajax_nonce: sbaNonce },
                dataType: 'json',
                success: function(res) {
                    if (res && res.success) {
                        $('#threat-ranking-body').html(res.data.html);
                        currentPage = page;
                        totalPages = Math.max(1, parseInt(res.data.total_pages, 10) || 1);
                        $('#sba-current-page-num').text(currentPage);
                        $('#sba-total-pages-num').text(totalPages);
                        $('#sba-threat-total').text(res.data.total || 0);
                        $('#sba-prev-page').prop('disabled', currentPage <= 1);
                        $('#sba-next-page').prop('disabled', !res.data.has_next);
                        $('#sba-jump-page').attr('max', totalPages);
                    } else {
                        $('#threat-ranking-body').html('<tr class="sba-empty-row"><td colspan="6" style="text-align:center;color:#d63638;">' + sba_i18n.loadFailed + ': ' + ((res && res.data) || sba_i18n.unknownError) + '</td></tr>');
                    }
                    isLoading = false;
                },
                error: function() {
                    $('#threat-ranking-body').html('<tr class="sba-empty-row"><td colspan="6" style="text-align:center;color:#d63638;">' + sba_i18n.networkError + '</td></tr>');
                    isLoading = false;
                }
            });
        }

        function doBan(ip, btn) {
            if (!ip) { sbaToast(sba_i18n.enterIp, 'error'); return; }
            if (!confirm(sba_i18n.banConfirm + ' ' + ip)) return;
            var original = btn.text();
            btn.prop('disabled', true).text(sba_i18n.banning);
            $.post(ajaxurl, { action: 'sba_ban_ip', ip: ip, _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) {
                    sbaToast(res.data.message, 'success');
                    if (res.data.ban_list_html) $('#sba-permanent-ban-list').html(res.data.ban_list_html);
                    $('#sba-manual-ban-ip').val('');
                    loadThreatRanking(currentPage);
                } else {
                    sbaToast((res && res.data) || sba_i18n.banFailed, 'error');
                }
                btn.prop('disabled', false).text(original);
            }, 'json').fail(function() {
                sbaToast(sba_i18n.banFailed, 'error');
                btn.prop('disabled', false).text(original);
            });
        }

        function doUnlock(ip, btn) {
            if (!ip) { sbaToast(sba_i18n.enterIp, 'error'); return; }
            if (!confirm(sba_i18n.unlockConfirm + ' ' + ip)) return;
            var original = btn.text();
            btn.prop('disabled', true).text(sba_i18n.unbanning);
            $.post(ajaxurl, { action: 'sba_unlock_ip', ip: ip, _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) {
                    sbaToast(res.data.message, 'success');
                    if (res.data.ban_list_html) $('#sba-permanent-ban-list').html(res.data.ban_list_html);
                    if (res.data.lock_list_html) $('#sba-login-lock-list').html(res.data.lock_list_html);
                    $('#sba-force-unlock-ip').val('');
                    loadThreatRanking(currentPage);
                } else {
                    sbaToast((res && res.data) || sba_i18n.unbanFailed, 'error');
                }
                btn.prop('disabled', false).text(original);
            }, 'json').fail(function() {
                sbaToast(sba_i18n.unbanFailed, 'error');
                btn.prop('disabled', false).text(original);
            });
        }

        $(document).on('click', '.sba-ban-ip-btn', function() { doBan($(this).data('ip'), $(this)); });
        $('#sba-manual-ban-btn').on('click', function() { doBan($.trim($('#sba-manual-ban-ip').val()), $(this)); });
        $(document).on('click', '.sba-unlock-ip-btn', function() { doUnlock($(this).data('ip'), $(this)); });
        $('#sba-force-unlock-btn').on('click', function() { doUnlock($.trim($('#sba-force-unlock-ip').val()), $(this)); });

        $(document).on('click', '.sba-unban-ip-btn', function() {
            var ip = $(this).data('ip');
            if (!confirm(sba_i18n.unbanConfirm + ' ' + ip)) return;
            var btn = $(this), original = btn.text();
            btn.prop('disabled', true).text(sba_i18n.unbanning);
            $.post(ajaxurl, { action: 'sba_unban_ip', ip: ip, _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) {
                    sbaToast(res.data.message, 'success');
                    if (res.data.ban_list_html) $('#sba-permanent-ban-list').html(res.data.ban_list_html);
                    loadThreatRanking(currentPage);
                } else {
                    sbaToast((res && res.data) || sba_i18n.unbanFailed, 'error');
                    btn.prop('disabled', false).text(original);
                }
            }, 'json').fail(function() {
                sbaToast(sba_i18n.unbanFailed, 'error');
                btn.prop('disabled', false).text(original);
            });
        });

        $('#sba-threat-search').on('input', function() {
            clearTimeout(searchTimer);
            searchTimer = setTimeout(function() { loadThreatRanking(1); }, 350);
        });
        $('#sba-threat-filter').on('change', function() { loadThreatRanking(1); });
        $('#sba-prev-page').on('click', function() { if (currentPage > 1 && !isLoading) loadThreatRanking(currentPage - 1); });
        $('#sba-next-page').on('click', function() { if (!isLoading) loadThreatRanking(currentPage + 1); });
        $('#sba-jump-btn').on('click', function() {
            var p = parseInt($('#sba-jump-page').val(), 10);
            if (!isNaN(p) && p >= 1 && p <= totalPages && !isLoading) loadThreatRanking(p);
        });
        $('#sba-jump-page').on('keydown', function(e) { if (e.key === 'Enter') { e.preventDefault(); $('#sba-jump-btn').click(); } });
        $('#sba-sync-btn').on('click', function() {
            var btn = $(this);
            btn.prop('disabled', true).text(sba_i18n.syncing);
            $.post(ajaxurl, { action: 'sba_sync_threat_ranking', _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) sbaToast(res.data.message, 'success');
                else sbaToast((res && res.data) || sba_i18n.syncFailed, 'error');
                btn.prop('disabled', false).text(sba_i18n.syncHistory);
                loadThreatRanking(1);
            }, 'json').fail(function() {
                sbaToast(sba_i18n.syncFailed, 'error');
                btn.prop('disabled', false).text(sba_i18n.syncHistory);
            });
        });

        loadThreatRanking(1);
    });
    </script>
    <?php
}

// ==================== 设置页面 ====================
function sba_settings_page() {
    if (!current_user_can('manage_options')) wp_die(esc_html__('权限不足', SBA_TEXT_DOMAIN));
    $opts = wp_parse_args(get_option('sba_settings', []), sba_get_default_settings());
    $admin_nonce = wp_create_nonce('sba_admin_action');
    $current_ip = sba_get_ip(true);
    $remote_addr = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $cf_hdr = (string)($_SERVER['HTTP_CF_CONNECTING_IP'] ?? '');
    $xreal_hdr = (string)($_SERVER['HTTP_X_REAL_IP'] ?? '');
    $xff_hdr = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
    $home_base = trailingslashit(home_url());
    ?>
    <div class="wrap sba-wrap">
        <?php settings_errors(); ?>
        <h1><?php esc_html_e('🛠️ SBA 防御设置', SBA_TEXT_DOMAIN); ?></h1>

        <div class="sba-card" style="background:#fffbe6;border-left:5px solid #faad14;">
            <h3><?php esc_html_e('📖 核心功能配置指南', SBA_TEXT_DOMAIN); ?></h3>
            <p><?php _e('1. <b>百万级缓存架构：</b>自动优先使用 Redis/Memcached 对象缓存或 PHP APCu，将 PV/轨迹/限流/拦截全部留存内存并在请求结束（fastcgi_finish_request）或每 5 分钟异步多行批量落库，正常访客 0 数据库写入。', SBA_TEXT_DOMAIN); ?></p>
            <p><?php _e('2. <b>入口保护：</b>启用登录入口物理封锁后，请在侧边栏（自定义 HTML / 文本小工具或页面）放置短代码：', SBA_TEXT_DOMAIN); ?>
                <span class="sba-copy-pill" data-copy="[sba_login_box]" title="<?php esc_attr_e('点击复制', SBA_TEXT_DOMAIN); ?>"><code>[sba_login_box]</code> 📋</span>
                &nbsp;<?php esc_html_e('统计卡片短代码：', SBA_TEXT_DOMAIN); ?>
                <span class="sba-copy-pill" data-copy="[sba_stats]" title="<?php esc_attr_e('点击复制', SBA_TEXT_DOMAIN); ?>"><code>[sba_stats]</code> 📋</span>
            </p>
            <p><?php _e('3. <b>IP 信任来源：</b>请查看下方实时检测的请求头，根据 CDN/反代环境准确选择，切勿随意放开不使用的代理头以防 IP 伪造。', SBA_TEXT_DOMAIN); ?></p>
            <p><?php _e('4. <b>AJAX 静态缓存补丁：</b>若站点开启了全站静态缓存（如 Nginx 缓存、WP Rocket、Cloudflare APO），开启后可同时准确记录 PV、UV 与访客轨迹，且自动去重。', SBA_TEXT_DOMAIN); ?></p>
        </div>

        <form method="post" action="options.php">
            <?php settings_fields('sba_settings_group'); ?>
            <div class="sba-grid">
                <div class="sba-col-stack">
                <div class="sba-card">
                    <h3><?php esc_html_e('✅ 信任通道与白名单', SBA_TEXT_DOMAIN); ?></h3>
                    <table class="form-table">
                        <tr>
                            <th><?php esc_html_e('用户名白名单', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <input type="text" name="sba_settings[user_whitelist]" value="<?php echo esc_attr($opts['user_whitelist']); ?>" class="regular-text" placeholder="editor1, author2" />
                                <br><small class="description"><?php esc_html_e('多个用户名用逗号分隔。登录这些用户时自动信任，豁免所有拦截。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('应急密钥', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                                    <input type="text" id="sba-emergency-key" name="sba_settings[emergency_entrance_key]" value="<?php echo esc_attr($opts['emergency_entrance_key']); ?>" class="regular-text" placeholder="<?php esc_attr_e('建议 16 位以上随机字符', SBA_TEXT_DOMAIN); ?>" />
                                    <button type="button" id="sba-gen-key-btn" class="button button-secondary"><?php esc_html_e('🎲 生成随机密钥', SBA_TEXT_DOMAIN); ?></button>
                                </div>
                                <div id="sba-emergency-preview" style="margin-top:6px;font-size:12px;color:#555;">
                                    <?php if (!empty($opts['emergency_entrance_key'])):
                                        $em_url = add_query_arg('sba_key', $opts['emergency_entrance_key'], $home_base);
                                    ?>
                                        <?php esc_html_e('一键解封加白链接：', SBA_TEXT_DOMAIN); ?>
                                        <span class="sba-copy-pill" data-copy="<?php echo esc_attr($em_url); ?>"><code><?php echo esc_html($em_url); ?></code> 📋</span>
                                    <?php else: ?>
                                        <small class="description"><?php esc_html_e('保存后访问 域名/?sba_key=密钥 可立即将当前 IP 加入白名单并解除封禁。', SBA_TEXT_DOMAIN); ?></small>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('内网 / Docker 保护', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[trust_internal_ip]" value="1" <?php checked($opts['trust_internal_ip'], 1); ?> /> <?php esc_html_e('自动信任本机与 Docker/K8s 内网 IP（172.16.0.0/12、10.0.0.0/8、192.168.0.0/16、127.0.0.1 等）', SBA_TEXT_DOMAIN); ?></label>
                                <br><small class="description"><?php esc_html_e('强烈建议开启：避免容器健康检查（curl/wget）、Nginx 内部回源或 WP-Cron 回环请求（172.x.x.x）触发 WAF 误拦截或被拉入黑名单。若站点位于反代之后，同时请在右侧正确选择「IP 信任来源」。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('IP / CIDR 白名单', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <textarea id="sba-ip-whitelist" name="sba_settings[ip_whitelist]" rows="4" style="width:100%" placeholder="1.2.3.4&#10;192.168.1.0/24&#10;2001:db8::/32"><?php echo esc_textarea($opts['ip_whitelist']); ?></textarea>
                                <div style="margin-top:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <button type="button" id="sba-whitelist-me-btn" class="button button-small"><?php echo esc_html(sprintf(__('➕ 将当前 IP (%s) 加入白名单', SBA_TEXT_DOMAIN), $current_ip)); ?></button>
                                    <small class="description"><?php esc_html_e('每行一个 IP 或 CIDR 网段，支持 IPv4 和 IPv6。', SBA_TEXT_DOMAIN); ?></small>
                                </div>
                            </td>
                        </tr>
                    </table>
                </div>

                <div class="sba-card">
                    <h3><?php esc_html_e('🔒 出站安全（SSRF 防御）', SBA_TEXT_DOMAIN); ?></h3>
                    <table class="form-table">
                        <tr>
                            <th><?php esc_html_e('DNS Rebinding 防护', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[ssrf_prevent_dns_rebind]" value="1" <?php checked($opts['ssrf_prevent_dns_rebind'], 1); ?> /> <?php esc_html_e('启用 cURL CURLOPT_RESOLVE 强制 IP 绑定（兼容 HTTPS/SNI/TLS 证书校验）', SBA_TEXT_DOMAIN); ?></label>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('出站 IP 白名单', SBA_TEXT_DOMAIN); ?></th>
                            <td><textarea name="sba_settings[outbound_whitelist]" rows="2" style="width:100%;" placeholder="<?php echo esc_attr__("192.168.1.100\n10.0.0.0/8", SBA_TEXT_DOMAIN); ?>"><?php echo esc_textarea($opts['outbound_whitelist']); ?></textarea></td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('额外黑名单 (CIDR)', SBA_TEXT_DOMAIN); ?></th>
                            <td><input type="text" name="sba_settings[ssrf_blacklist]" value="<?php echo esc_attr($opts['ssrf_blacklist']); ?>" style="width:100%;" placeholder="192.0.2.0/24, 203.0.113.0/24" /></td>
                        </tr>
                    </table>
                </div>
                </div>

                <div class="sba-card">
                    <h3><?php esc_html_e('🚫 防御策略与入口控制', SBA_TEXT_DOMAIN); ?></h3>
                    <table class="form-table">
                        <tr>
                            <th><?php esc_html_e('入口物理封锁', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[enable_login_lock]" value="1" <?php checked($opts['enable_login_lock'], 1); ?> /> <?php esc_html_e('封锁未授权访问 wp-login.php 和 wp-admin 目录（推荐，请先部署 [sba_login_box]）', SBA_TEXT_DOMAIN); ?></label>
                                <div style="margin-top:6px;">
                                    <input type="url" name="sba_settings[custom_login_url]" value="<?php echo esc_attr($opts['custom_login_url']); ?>" style="width:100%" placeholder="<?php esc_attr_e('可选：放置 [sba_login_box] 的页面地址（如 https://你的域名/login/）', SBA_TEXT_DOMAIN); ?>" />
                                    <small class="description"><?php esc_html_e('填写后可自动接管站内登录引导及密码重置完成后的“登录”跳转，避免跳向被封锁的 wp-login.php。', SBA_TEXT_DOMAIN); ?></small>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('REST API 防护', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[enable_rest_lock]" value="1" <?php checked($opts['enable_rest_lock'], 1); ?> /> <?php esc_html_e('限制未登录访客访问敏感 /wp/v2/ REST API 端点', SBA_TEXT_DOMAIN); ?></label>
                                <div style="margin-top:6px;">
                                    <input type="text" name="sba_settings[rest_whitelist]" value="<?php echo esc_attr($opts['rest_whitelist']); ?>" style="width:100%" placeholder="<?php esc_attr_e('放行命名空间（逗号分隔），如：contact-form-7, wc', SBA_TEXT_DOMAIN); ?>" />
                                    <small class="description"><?php esc_html_e('若使用了 Contact Form 7、WooCommerce 等需匿名调用 REST 的插件，可在此添加命名空间白名单。', SBA_TEXT_DOMAIN); ?></small>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('CC 封禁阈值', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <input type="number" min="0" name="sba_settings[auto_block_limit]" value="<?php echo esc_attr($opts['auto_block_limit']); ?>" class="small-text" /> <?php esc_html_e('次/分', SBA_TEXT_DOMAIN); ?>
                                <br><small class="description"><?php esc_html_e('单 IP 每分钟请求超过此值自动拦截（0 为关闭）。采用精确固定分钟窗口，不再误伤慢速正常浏览。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('惯犯自动永久封禁', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <input type="number" min="0" name="sba_settings[auto_ban_threshold]" value="<?php echo esc_attr($opts['auto_ban_threshold']); ?>" class="small-text" /> <?php esc_html_e('次累计拦截（0 为关闭）', SBA_TEXT_DOMAIN); ?>
                                <br><small class="description"><?php esc_html_e('建议设为 50~200：单 IP 恶意探测累计达标后自动拉黑并在最早期拦截，节省数据库和 CPU 消耗（自动豁免白名单与 Cloudflare 官方节点）。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('日志保留天数', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <input type="number" min="7" max="180" name="sba_settings[log_retention_days]" value="<?php echo esc_attr($opts['log_retention_days']); ?>" class="small-text" /> <?php esc_html_e('天（7 ~ 180）', SBA_TEXT_DOMAIN); ?>
                                <br><small class="description"><?php esc_html_e('每日定时任务自动清理超过该天数的历史轨迹与拦截日志，防止数据库无限膨胀。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('封禁邮件告警', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[enable_alert_email]" value="1" <?php checked($opts['enable_alert_email'], 1); ?> /> <?php esc_html_e('登录连续失败触发 24h 封禁时发送邮件提醒站长（内置每小时最多 5 封节流，防止撞库引发邮件风暴）', SBA_TEXT_DOMAIN); ?></label>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('IP 信任来源', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <select name="sba_settings[ip_source]">
                                    <option value="REMOTE_ADDR" <?php selected($opts['ip_source'], 'REMOTE_ADDR'); ?>><?php esc_html_e('REMOTE_ADDR (标准直连)', SBA_TEXT_DOMAIN); ?></option>
                                    <option value="HTTP_CF_CONNECTING_IP" <?php selected($opts['ip_source'], 'HTTP_CF_CONNECTING_IP'); ?>><?php esc_html_e('Cloudflare (CF-Connecting-IP)', SBA_TEXT_DOMAIN); ?></option>
                                    <option value="HTTP_X_REAL_IP" <?php selected($opts['ip_source'], 'HTTP_X_REAL_IP'); ?>><?php esc_html_e('Nginx 转发 (X-Real-IP)', SBA_TEXT_DOMAIN); ?></option>
                                    <option value="HTTP_X_FORWARDED_FOR" <?php selected($opts['ip_source'], 'HTTP_X_FORWARDED_FOR'); ?>><?php esc_html_e('标准代理 (X-Forwarded-For)', SBA_TEXT_DOMAIN); ?></option>
                                </select>
                                <div class="sba-diag-box">
                                    <div><strong><?php esc_html_e('当前最终识别 IP：', SBA_TEXT_DOMAIN); ?></strong><code><?php echo esc_html($current_ip); ?></code>
                                        <?php echo sba_is_internal_ip($current_ip) ? '<span class="sba-badge sba-badge-danger">' . esc_html__('内网 IP，请切换代理头', SBA_TEXT_DOMAIN) . '</span>' : '<span class="sba-badge sba-badge-ok">' . esc_html__('公网有效', SBA_TEXT_DOMAIN) . '</span>'; ?>
                                    </div>
                                    <div><code>REMOTE_ADDR</code>: <?php echo esc_html($remote_addr ?: '—'); ?>
                                        <?php if ($cf_hdr !== '') echo ' &nbsp;|&nbsp; <code>CF_IP</code>: ' . esc_html($cf_hdr); ?>
                                        <?php if ($xreal_hdr !== '') echo ' &nbsp;|&nbsp; <code>X-Real-IP</code>: ' . esc_html($xreal_hdr); ?>
                                        <?php if ($xff_hdr !== '') echo ' &nbsp;|&nbsp; <code>XFF</code>: ' . esc_html($xff_hdr); ?>
                                    </div>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('缓存运行模式', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <select name="sba_settings[cache_mode]">
                                    <option value="auto" <?php selected($opts['cache_mode'], 'auto'); ?>><?php esc_html_e('自动检测（推荐：Redis/Memcached → APCu → /dev/shm → 降级）', SBA_TEXT_DOMAIN); ?></option>
                                    <option value="direct" <?php selected($opts['cache_mode'], 'direct'); ?>><?php esc_html_e('强制直写兼容模式（关闭内存缓冲，仅在异常对象缓存或调试时使用）', SBA_TEXT_DOMAIN); ?></option>
                                </select>
                                <br><small class="description"><?php esc_html_e('默认自动识别环境，无需手动开关 Redis。即使未安装 Redis，Linux/Docker 仍可自动利用 APCu 或 /dev/shm 内存限流，且定时自动清理过期临时缓存防止 wp_options 膨胀。', SBA_TEXT_DOMAIN); ?></small>
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('AJAX 异步统计', SBA_TEXT_DOMAIN); ?></th>
                            <td><label><input type="checkbox" name="sba_settings[enable_ajax_patch]" value="1" <?php checked($opts['enable_ajax_patch'], 1); ?> /> <?php esc_html_e('启用异步统计（解决全站静态 HTML 缓存导致的 PV/UV/轨迹丢失，且不在静态页输出 Set-Cookie）', SBA_TEXT_DOMAIN); ?></label></td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('追加拦截路径', SBA_TEXT_DOMAIN); ?></th>
                            <td><input type="text" name="sba_settings[evil_paths]" value="<?php echo esc_attr($opts['evil_paths']); ?>" style="width:100%" placeholder="/test.php, /backup.zip" /></td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('爬虫特征正则', SBA_TEXT_DOMAIN); ?></th>
                            <td><input type="text" name="sba_settings[scraper_paths]" value="<?php echo esc_attr($opts['scraper_paths']); ?>" style="width:100%" /></td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('高级策略', SBA_TEXT_DOMAIN); ?></th>
                            <td><label><input type="checkbox" name="sba_settings[enable_cookie_check]" value="1" <?php checked($opts['enable_cookie_check'], 1); ?> /> <?php esc_html_e('启用 Cookie 身份校验（无状态脚本限流减半）', SBA_TEXT_DOMAIN); ?></label></td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('拦截重定向', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <input type="url" name="sba_settings[block_target_url]" value="<?php echo esc_attr($opts['block_target_url']); ?>" style="width:100%" placeholder="<?php esc_attr_e('留空则返回 403 页面；填写外站地址如 https://example.com', SBA_TEXT_DOMAIN); ?>" />
                            </td>
                        </tr>
                        <tr>
                            <th><?php esc_html_e('卸载数据策略', SBA_TEXT_DOMAIN); ?></th>
                            <td>
                                <label><input type="checkbox" name="sba_settings[delete_data_on_uninstall]" value="1" <?php checked($opts['delete_data_on_uninstall'], 1); ?> /> <?php esc_html_e('删除插件时彻底清空所有 SBA 数据表、配置项与临时文件（默认关闭以防重装误丢数据）', SBA_TEXT_DOMAIN); ?></label>
                            </td>
                        </tr>
                    </table>
                </div>
            </div>

            <?php submit_button(__('💾 保存全部设置', SBA_TEXT_DOMAIN)); ?>
        </form>

        <div class="sba-card">
            <h3><?php esc_html_e('📁 IP 归属地库 (ip2region xdb) 分片上传', SBA_TEXT_DOMAIN); ?></h3>
            <?php foreach (['v4' => __('IPv4 库', SBA_TEXT_DOMAIN), 'v6' => __('IPv6 库', SBA_TEXT_DOMAIN)] as $type => $label):
                $file_path = $type === 'v4' ? SBA_IP_V4_FILE : SBA_IP_V6_FILE;
                $exists = file_exists($file_path) && filesize($file_path) > 0;
            ?>
            <div style="margin-bottom:20px;">
                <p>
                    <strong><?php echo esc_html($label); ?></strong>
                    <?php if ($exists): ?>
                        <span class="sba-badge sba-badge-ok">✓ <?php echo esc_html(__('已上传', SBA_TEXT_DOMAIN) . ' (' . size_format(filesize($file_path)) . ' · ' . wp_date('Y-m-d H:i', filemtime($file_path)) . ')'); ?></span>
                        <button type="button" class="button button-small sba-delete-xdb-btn" data-type="<?php echo esc_attr($type); ?>" style="margin-left:8px;color:#d63638;"><?php esc_html_e('删除', SBA_TEXT_DOMAIN); ?></button>
                    <?php else: ?>
                        <span class="sba-badge sba-badge-danger">✗ <?php esc_html_e('未上传', SBA_TEXT_DOMAIN); ?></span>
                    <?php endif; ?>
                </p>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <input type="file" id="sba-ip-<?php echo esc_attr($type); ?>-file" accept=".xdb">
                    <button type="button" id="sba-upload-<?php echo esc_attr($type); ?>-btn" class="button button-primary"><?php echo esc_html(__('上传', SBA_TEXT_DOMAIN) . ' ' . $label); ?></button>
                    <button type="button" id="sba-cancel-upload-<?php echo esc_attr($type); ?>-btn" class="button button-secondary" style="display:none;"><?php esc_html_e('取消上传', SBA_TEXT_DOMAIN); ?></button>
                </div>
                <div id="sba-upload-<?php echo esc_attr($type); ?>-progress" style="display:none;margin-top:10px;">
                    <div style="background:#f0f0f0;height:20px;border-radius:10px;overflow:hidden;width:100%;max-width:420px;">
                        <div id="sba-upload-<?php echo esc_attr($type); ?>-bar" style="background:#2271b1;width:0%;height:100%;transition:width 0.25s;text-align:center;color:#fff;line-height:20px;font-size:12px;">0%</div>
                    </div>
                    <div id="sba-upload-<?php echo esc_attr($type); ?>-status" style="margin-top:5px;font-size:12px;color:#555;"></div>
                </div>
            </div>
            <?php if ($type === 'v4') echo '<hr style="margin:20px 0;">'; endforeach; ?>
        </div>

        <?php sba_environment_panel(); ?>
    </div>

    <script>
    jQuery(document).ready(function($) {
        var sbaNonce = <?php echo wp_json_encode($admin_nonce); ?>;
        var homeBase = <?php echo wp_json_encode($home_base); ?>;

        // 一键复制短代码 / 应急链接
        $(document).on('click', '.sba-copy-pill', function() {
            var text = $(this).data('copy');
            if (!text) return;
            var done = function() {
                sbaToast(<?php echo wp_json_encode(__('已复制到剪贴板', SBA_TEXT_DOMAIN)); ?>, 'success');
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(done);
            } else {
                var tmp = $('<textarea>').val(text).appendTo('body').select();
                document.execCommand('copy');
                tmp.remove();
                done();
            }
        });

        // 随机生成 24 位强应急密钥
        $('#sba-gen-key-btn').on('click', function() {
            var chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
            var arr = new Uint8Array(24);
            if (window.crypto && window.crypto.getRandomValues) {
                window.crypto.getRandomValues(arr);
            } else {
                for (var i = 0; i < 24; i++) arr[i] = Math.floor(Math.random() * 256);
            }
            var key = '';
            for (var j = 0; j < arr.length; j++) key += chars[arr[j] % chars.length];
            $('#sba-emergency-key').val(key);
            var fullUrl = homeBase + '?sba_key=' + encodeURIComponent(key);
            $('#sba-emergency-preview').html(
                <?php echo wp_json_encode(__('新链接预览（请点击底部“保存全部设置”生效）：', SBA_TEXT_DOMAIN)); ?>
                + '<br><code style="word-break:break-all;">' + $('<div/>').text(fullUrl).html() + '</code>'
            );
            sbaToast(<?php echo wp_json_encode(__('已生成强随机应急密钥，记得点击底部保存设置', SBA_TEXT_DOMAIN)); ?>, 'success');
        });

        // 一键将当前 IP 加入白名单
        $('#sba-whitelist-me-btn').on('click', function() {
            var btn = $(this);
            btn.prop('disabled', true);
            $.post(ajaxurl, { action: 'sba_whitelist_my_ip', _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) {
                    $('#sba-ip-whitelist').val(res.data.whitelist);
                    sbaToast(res.data.message, 'success');
                } else {
                    sbaToast((res && res.data) || <?php echo wp_json_encode(__('操作失败', SBA_TEXT_DOMAIN)); ?>, 'error');
                }
                btn.prop('disabled', false);
            }, 'json').fail(function() {
                sbaToast(<?php echo wp_json_encode(__('网络错误', SBA_TEXT_DOMAIN)); ?>, 'error');
                btn.prop('disabled', false);
            });
        });

        // 删除已上传的 xdb 库
        $('.sba-delete-xdb-btn').on('click', function() {
            var type = $(this).data('type');
            if (!confirm(<?php echo wp_json_encode(__('确定要删除该 IP 归属地数据库文件吗？', SBA_TEXT_DOMAIN)); ?>)) return;
            $.post(ajaxurl, { action: 'sba_delete_xdb', type: type, _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) location.reload();
                else sbaToast((res && res.data) || <?php echo wp_json_encode(__('删除失败', SBA_TEXT_DOMAIN)); ?>, 'error');
            }, 'json');
        });

        // 强制刷写写缓冲队列
        $('#sba-flush-cache-btn').on('click', function() {
            var btn = $(this);
            btn.prop('disabled', true);
            $.post(ajaxurl, { action: 'sba_flush_cache', _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) sbaToast(res.data.message, 'success');
                else sbaToast((res && res.data) || <?php echo wp_json_encode(__('操作失败', SBA_TEXT_DOMAIN)); ?>, 'error');
                btn.prop('disabled', false);
            }, 'json').fail(function() {
                sbaToast(<?php echo wp_json_encode(__('网络错误', SBA_TEXT_DOMAIN)); ?>, 'error');
                btn.prop('disabled', false);
            });
        });

        // 立即清理过期日志
        $('#sba-cleanup-now-btn').on('click', function() {
            if (!confirm(<?php echo wp_json_encode(__('确定要按当前“日志保留天数”立即清理过期日志吗？', SBA_TEXT_DOMAIN)); ?>)) return;
            var btn = $(this);
            btn.prop('disabled', true);
            $.post(ajaxurl, { action: 'sba_manual_cleanup', _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success) {
                    sbaToast(res.data.message, 'success');
                    setTimeout(function() { location.reload(); }, 1000);
                } else {
                    sbaToast((res && res.data) || <?php echo wp_json_encode(__('清理失败', SBA_TEXT_DOMAIN)); ?>, 'error');
                    btn.prop('disabled', false);
                }
            }, 'json').fail(function() {
                sbaToast(<?php echo wp_json_encode(__('网络错误', SBA_TEXT_DOMAIN)); ?>, 'error');
                btn.prop('disabled', false);
            });
        });

        // 导出 JSON 配置（自动脱敏应急密钥）
        $('#sba-export-config-btn').on('click', function() {
            $.post(ajaxurl, { action: 'sba_export_config', _ajax_nonce: sbaNonce }, function(res) {
                if (res && res.success && res.data && res.data.config) {
                    var blob = new Blob([JSON.stringify(res.data.config, null, 2)], { type: 'application/json' });
                    var a = document.createElement('a');
                    a.href = URL.createObjectURL(blob);
                    a.download = 'sba-config-' + new Date().toISOString().slice(0, 10) + '.json';
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    sbaToast(<?php echo wp_json_encode(__('配置已导出（已自动脱敏应急密钥与 SMTP 密码）', SBA_TEXT_DOMAIN)); ?>, 'success');
                } else {
                    sbaToast(<?php echo wp_json_encode(__('导出失败', SBA_TEXT_DOMAIN)); ?>, 'error');
                }
            }, 'json');
        });

        // 导入 JSON 配置
        $('#sba-import-config-btn').on('click', function() {
            $('#sba-import-config-file').val('').trigger('click');
        });
        $('#sba-import-config-file').on('change', function() {
            var file = this.files && this.files[0];
            if (!file) return;
            var reader = new FileReader();
            reader.onload = function(ev) {
                if (!confirm(<?php echo wp_json_encode(__('确定要导入此配置文件并覆盖当前防御规则与封禁名单吗？（原有应急密钥将被安全保留）', SBA_TEXT_DOMAIN)); ?>)) return;
                $.post(ajaxurl, { action: 'sba_import_config', config_json: ev.target.result, _ajax_nonce: sbaNonce }, function(res) {
                    if (res && res.success) {
                        sbaToast(res.data.message, 'success');
                        setTimeout(function() { location.reload(); }, 1000);
                    } else {
                        sbaToast((res && res.data) || <?php echo wp_json_encode(__('导入失败', SBA_TEXT_DOMAIN)); ?>, 'error');
                    }
                }, 'json');
            };
            reader.readAsText(file);
        });
    });
    </script>
    <?php
    sba_upload_script();
}

function sba_environment_panel() {
    global $wpdb;
    $dir_writable = is_dir(SBA_IP_DATA_DIR) && is_writable(SBA_IP_DATA_DIR);
    $cache_mode = (string)sba_get_option('cache_mode', 'auto');
    $cache_drv = sba_cache_driver();
    $has_shm = ($cache_drv === 'none' && $cache_mode !== 'direct' && sba_shm_dir() !== '');
    if ($cache_mode === 'direct') {
        $cache_html = '<span style="color:#666;">⚙ ' . esc_html__('强制直写兼容模式（已手动关闭内存缓冲）', SBA_TEXT_DOMAIN) . '</span>';
    } elseif ($cache_drv === 'object_cache') {
        $cache_html = '<span style="color:#1e8e3e;">✓ ' . esc_html__('Redis/Memcached（百万级最佳）', SBA_TEXT_DOMAIN) . '</span>';
    } elseif ($cache_drv === 'apcu') {
        $cache_html = '<span style="color:#1e8e3e;">✓ ' . esc_html__('PHP APCu（单机高速内存）', SBA_TEXT_DOMAIN) . '</span>';
    } elseif ($has_shm) {
        $cache_html = '<span style="color:#2271b1;">✓ ' . esc_html__('Linux /dev/shm 内存限流 + 直写（百万级建议开 Redis/APCu）', SBA_TEXT_DOMAIN) . '</span>';
    } else {
        $cache_html = '<span style="color:#d9822b;">⚠ ' . esc_html__('纯数据库降级模式（中大流量建议启用 Redis 或 APCu）', SBA_TEXT_DOMAIN) . '</span>';
    }

    $table_labels = [
        $wpdb->prefix . 'dis_stats'          => __('访客轨迹表', SBA_TEXT_DOMAIN),
        $wpdb->prefix . 'sba_blocked_log'    => __('拦截日志表', SBA_TEXT_DOMAIN),
        $wpdb->prefix . 'sba_threat_summary' => __('威胁汇总表', SBA_TEXT_DOMAIN),
        $wpdb->prefix . 'sba_login_failures' => __('登录失败表', SBA_TEXT_DOMAIN),
    ];
    $table_stats = [];
    foreach ($table_labels as $tbl => $lbl) {
        $status = $wpdb->get_row($wpdb->prepare("SHOW TABLE STATUS LIKE %s", $tbl));
        $bytes = $status ? ((int)$status->Data_length + (int)$status->Index_length) : 0;
        // 超过 10MB 的大表采用 O(1) 引擎元数据估算行数，避免设置页触发慢查询全索引扫描
        if ($bytes > 10 * 1024 * 1024 && $status && isset($status->Rows)) {
            $rows = (int)$status->Rows;
            $is_est = true;
        } else {
            $rows = (int)$wpdb->get_var("SELECT COUNT(*) FROM `$tbl`");
            $is_est = false;
        }
        $table_stats[] = ['label' => $lbl, 'rows' => $rows, 'est' => $is_est, 'size' => size_format($bytes)];
    }
    ?>
    <div class="sba-grid">
        <div class="sba-card">
            <h3><?php esc_html_e('⚙️ 服务器环境检测', SBA_TEXT_DOMAIN); ?></h3>
            <div class="sba-env-grid">
                <div class="sba-env-item"><span class="sba-env-label"><?php esc_html_e('PHP 版本', SBA_TEXT_DOMAIN); ?></span><span class="sba-env-val"><?php echo esc_html(PHP_VERSION); ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label">upload_max_filesize</span><span class="sba-env-val"><?php echo esc_html((string)ini_get('upload_max_filesize')); ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label">post_max_size</span><span class="sba-env-val"><?php echo esc_html((string)ini_get('post_max_size')); ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label">memory_limit</span><span class="sba-env-val"><?php echo esc_html((string)ini_get('memory_limit')); ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label">max_execution_time</span><span class="sba-env-val"><?php echo esc_html((string)ini_get('max_execution_time')); ?> <?php esc_html_e('秒', SBA_TEXT_DOMAIN); ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label">cURL</span><span class="sba-env-val"><?php echo extension_loaded('curl') ? '<span style="color:#1e8e3e;">✓ ' . esc_html__('已启用', SBA_TEXT_DOMAIN) . '</span>' : '<span style="color:#d63638;">✗ ' . esc_html__('未启用', SBA_TEXT_DOMAIN) . '</span>'; ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label"><?php esc_html_e('IP 库目录可写', SBA_TEXT_DOMAIN); ?></span><span class="sba-env-val"><?php echo $dir_writable ? '<span style="color:#1e8e3e;">✓ ' . esc_html__('正常', SBA_TEXT_DOMAIN) . '</span>' : '<span style="color:#d63638;">✗ ' . esc_html__('不可写', SBA_TEXT_DOMAIN) . '</span>'; ?></span></div>
                <div class="sba-env-item"><span class="sba-env-label"><?php esc_html_e('ip2region 类库', SBA_TEXT_DOMAIN); ?></span><span class="sba-env-val"><?php echo SBA_USE_OFFICIAL ? '<span style="color:#1e8e3e;">✓ ' . esc_html__('官方版 (v4+v6)', SBA_TEXT_DOMAIN) . '</span>' : '<span style="color:#d9822b;">⚠ ' . esc_html__('降级版 (仅v4)', SBA_TEXT_DOMAIN) . '</span>'; ?></span></div>
                <div class="sba-env-item sba-env-item-full"><span class="sba-env-label"><?php esc_html_e('内存缓存引擎', SBA_TEXT_DOMAIN); ?></span><span class="sba-env-val"><?php echo $cache_html; ?></span></div>
            </div>
        </div>

        <div class="sba-card">
            <h3><?php esc_html_e('📦 数据库维护与配置备份', SBA_TEXT_DOMAIN); ?></h3>
            <div class="sba-env-grid" style="margin-bottom:14px;">
                <?php foreach ($table_stats as $ts): ?>
                <div class="sba-env-item">
                    <span class="sba-env-label"><?php echo esc_html($ts['label']); ?></span>
                    <span class="sba-env-val"><?php echo (!empty($ts['est']) ? '≈ ' : '') . number_format($ts['rows']); ?> <?php esc_html_e('行', SBA_TEXT_DOMAIN); ?> <small style="color:#777;">(<?php echo esc_html($ts['size']); ?>)</small></span>
                </div>
                <?php endforeach; ?>
            </div>
            <div class="sba-toolbar" style="margin-bottom:10px;">
                <button type="button" id="sba-flush-cache-btn" class="button button-secondary"><?php esc_html_e('⚡ 强制刷写缓冲入库', SBA_TEXT_DOMAIN); ?></button>
                <button type="button" id="sba-cleanup-now-btn" class="button button-secondary"><?php esc_html_e('🧹 立即清理过期日志', SBA_TEXT_DOMAIN); ?></button>
            </div>
            <div class="sba-toolbar">
                <button type="button" id="sba-export-config-btn" class="button button-secondary"><?php esc_html_e('📤 导出配置 JSON', SBA_TEXT_DOMAIN); ?></button>
                <button type="button" id="sba-import-config-btn" class="button button-secondary"><?php esc_html_e('📥 导入配置 JSON', SBA_TEXT_DOMAIN); ?></button>
                <input type="file" id="sba-import-config-file" accept=".json,application/json" style="display:none;">
            </div>
            <p class="description" style="margin-top:8px;"><?php esc_html_e('导出的 JSON 含防御规则与永久封禁名单，自动脱敏不包含应急密钥及 SMTP 密码，便于多站点迁移或重装恢复。', SBA_TEXT_DOMAIN); ?></p>
        </div>
    </div>
    <?php
}

// ==================== XDB 分片上传脚本与后端处理（修复 413 重切分、响应判断、原子落盘与 XDB 校验） ====================
function sba_upload_script() {
    $upload_nonce = wp_create_nonce('sba_upload_xdb');
    $ui_i18n = [
        'boostChunk'    => __('网络良好，分片大小提升至', SBA_TEXT_DOMAIN),
        'uploadFailed'  => __('上传失败', SBA_TEXT_DOMAIN),
        'chunkTooLarge' => __('单片过大，已自动降级分片大小并重新切分：', SBA_TEXT_DOMAIN),
        'networkError'  => __('网络错误', SBA_TEXT_DOMAIN),
        'timeout'       => __('上传超时', SBA_TEXT_DOMAIN),
        'range'         => __('区间', SBA_TEXT_DOMAIN),
        'retryLater'    => __('上传失败，秒后重试：', SBA_TEXT_DOMAIN),
        'statusFailed'  => __('查询上传进度失败', SBA_TEXT_DOMAIN),
        'cancelFailed'  => __('中断请求失败', SBA_TEXT_DOMAIN),
        'preparing'     => __('准备上传，当前分片大小', SBA_TEXT_DOMAIN),
        'remaining'     => __('剩余区间数：', SBA_TEXT_DOMAIN),
        'doneReload'    => __('上传并校验成功，正在刷新页面...', SBA_TEXT_DOMAIN),
        'chunkOk'       => __('上传成功', SBA_TEXT_DOMAIN),
        'incomplete'    => __('上传未完全完成，请重试', SBA_TEXT_DOMAIN),
        'pickFile'      => __('请先选择文件', SBA_TEXT_DOMAIN),
        'onlyXdb'       => __('只允许上传 .xdb 格式的文件', SBA_TEXT_DOMAIN),
        'emptyFile'     => __('文件内容为空，无法上传', SBA_TEXT_DOMAIN),
        'confirmCancel' => __('确定要中断上传并清理已上传的临时分片吗？', SBA_TEXT_DOMAIN),
        'canceling'     => __('正在中断并清理临时文件...', SBA_TEXT_DOMAIN),
        'canceled'      => __('已中断上传，临时文件已清理', SBA_TEXT_DOMAIN),
    ];
    ?>
    <script>
    jQuery(document).ready(function($) {
        var i18n = <?php echo wp_json_encode($ui_i18n); ?>;
        var uploadNonce = <?php echo wp_json_encode($upload_nonce); ?>;
        var initChunk = <?php echo (int)SBA_CHUNK_SIZE_INITIAL; ?>;
        var minChunk  = <?php echo (int)SBA_MIN_CHUNK_SIZE; ?>;
        var maxChunk  = <?php echo (int)SBA_MAX_CHUNK_SIZE; ?>;

        function createUploader(type, fileInputId, uploadBtnId, cancelBtnId, progressDivId, barId, statusId) {
            var currentFile = null, isUploading = false, chunkSize = initChunk, consecutiveSuccess = 0, uploadedParts = [], maxRetries = 5;

            function sleep(ms) { return new Promise(function(resolve) { setTimeout(resolve, ms); }); }

            function sendSingleChunk(formData) {
                return new Promise(function(resolve, reject) {
                    var xhr = new XMLHttpRequest();
                    xhr.open('POST', ajaxurl, true);
                    xhr.timeout = 60000;
                    xhr.onload = function() {
                        if (xhr.status === 200) {
                            try {
                                var res = JSON.parse(xhr.responseText);
                                if (res && res.success) {
                                    consecutiveSuccess++;
                                    if (consecutiveSuccess >= 3 && chunkSize < maxChunk) {
                                        chunkSize = Math.min(chunkSize * 2, maxChunk);
                                        consecutiveSuccess = 0;
                                    }
                                    resolve(res);
                                } else {
                                    reject(new Error((res && res.data && (res.data.message || res.data)) || i18n.uploadFailed));
                                }
                            } catch (e) {
                                reject(e);
                            }
                        } else if (xhr.status === 413) {
                            var err = new Error('HTTP_413');
                            err.code = 413;
                            reject(err);
                        } else {
                            reject(new Error('HTTP ' + xhr.status));
                        }
                    };
                    xhr.onerror = function() { reject(new Error(i18n.networkError)); };
                    xhr.ontimeout = function() { reject(new Error(i18n.timeout)); };
                    xhr.send(formData);
                });
            }

            function mergeIntervals(intervals) {
                if (!intervals || intervals.length === 0) return [];
                intervals.sort(function(a, b) { return a.start - b.start; });
                var merged = [{ start: intervals[0].start, end: intervals[0].end }];
                for (var i = 1; i < intervals.length; i++) {
                    var last = merged[merged.length - 1], curr = intervals[i];
                    if (curr.start <= last.end) last.end = Math.max(last.end, curr.end);
                    else merged.push({ start: curr.start, end: curr.end });
                }
                return merged;
            }

            function getRemainingIntervals(fileSize, uploaded) {
                var merged = mergeIntervals(uploaded), remaining = [], cursor = 0;
                for (var i = 0; i < merged.length; i++) {
                    if (cursor < merged[i].start) remaining.push({ start: cursor, end: merged[i].start });
                    cursor = merged[i].end;
                }
                if (cursor < fileSize) remaining.push({ start: cursor, end: fileSize });
                return remaining;
            }

            function getUploadedParts(filename, fileSize) {
                return new Promise(function(resolve, reject) {
                    $.post(ajaxurl, { action: 'sba_upload_xdb_status', type: type, filename: filename, file_size: fileSize, _wpnonce: uploadNonce }, function(res) {
                        if (res && res.success) resolve(res.data.parts || []);
                        else reject(new Error((res && res.data) || i18n.statusFailed));
                    }, 'json').fail(function() { reject(new Error(i18n.statusFailed)); });
                });
            }

            function cancelUpload(filename, fileSize) {
                return new Promise(function(resolve, reject) {
                    $.post(ajaxurl, { action: 'sba_upload_xdb_cancel', type: type, filename: filename, file_size: fileSize, _wpnonce: uploadNonce }, function(res) {
                        if (res && res.success) resolve();
                        else reject(new Error((res && res.data) || i18n.cancelFailed));
                    }, 'json').fail(function() { reject(new Error(i18n.cancelFailed)); });
                });
            }

            async function uploadFileInChunks(file) {
                if (isUploading) return;
                currentFile = file;
                isUploading = true;
                $('#' + uploadBtnId).prop('disabled', true);
                $('#' + cancelBtnId).show();

                try {
                    var uploaded = await getUploadedParts(file.name, file.size);
                    uploadedParts = uploaded;
                    var remainingIntervals = getRemainingIntervals(file.size, uploadedParts);
                    var totalBytes = file.size;
                    var uploadedBytes = uploadedParts.reduce(function(sum, p) { return sum + (p.end - p.start); }, 0);
                    var initialPercent = Math.min(100, Math.round((uploadedBytes / totalBytes) * 100));
                    $('#' + progressDivId).show();
                    $('#' + barId).css('width', initialPercent + '%').text(initialPercent + '%');
                    $('#' + statusId).text(i18n.preparing + ' ' + (chunkSize / 1024 / 1024).toFixed(1) + 'MB，' + i18n.remaining + remainingIntervals.length);

                    for (var idx = 0; idx < remainingIntervals.length; idx++) {
                        if (!isUploading) break;
                        var interval = remainingIntervals[idx];
                        var start = interval.start;

                        while (start < interval.end && isUploading) {
                            var sent = false;
                            var attempt = 0;
                            var chunkEnd = Math.min(start + chunkSize, interval.end);

                            while (!sent && isUploading) {
                                attempt++;
                                chunkEnd = Math.min(start + chunkSize, interval.end);
                                var formData = new FormData();
                                formData.append('action', 'sba_upload_xdb_chunk');
                                formData.append('file_chunk', file.slice(start, chunkEnd));
                                formData.append('type', type);
                                formData.append('filename', file.name);
                                formData.append('start', start);
                                formData.append('end', chunkEnd);
                                formData.append('file_size', file.size);
                                formData.append('_wpnonce', uploadNonce);

                                try {
                                    var response = await sendSingleChunk(formData);
                                    sent = true;
                                    if (response && response.data && response.data.completed) {
                                        isUploading = false;
                                        $('#' + barId).css('width', '100%').text('100%');
                                        $('#' + statusId).html('<span style="color:#46b450;">✓ ' + i18n.doneReload + '</span>');
                                        setTimeout(function() { location.reload(); }, 1200);
                                        return;
                                    }
                                    uploadedParts.push({ start: start, end: chunkEnd });
                                    uploadedParts = mergeIntervals(uploadedParts);
                                    var uploadedNow = uploadedParts.reduce(function(sum, p) { return sum + (p.end - p.start); }, 0);
                                    var percent = Math.min(99, Math.round((uploadedNow / totalBytes) * 100));
                                    $('#' + barId).css('width', percent + '%').text(percent + '%');
                                    $('#' + statusId).text(i18n.range + ' ' + start + '-' + chunkEnd + ' ' + i18n.chunkOk + ' (' + percent + '%)');
                                    start = chunkEnd;
                                } catch (err) {
                                    consecutiveSuccess = 0;
                                    if (err && err.code === 413 && chunkSize > minChunk) {
                                        chunkSize = Math.max(Math.floor(chunkSize / 2), minChunk);
                                        $('#' + statusId).html('<span style="color:#d63638;">' + i18n.chunkTooLarge + (chunkSize / 1024 / 1024).toFixed(2) + 'MB</span>');
                                        attempt = 0;
                                        await sleep(500);
                                        continue;
                                    }
                                    if (attempt >= maxRetries) throw err;
                                    var wait = 1000 * Math.pow(2, attempt - 1);
                                    $('#' + statusId).html('<span style="color:#d63638;">' + i18n.range + ' ' + start + '-' + chunkEnd + ' ' + i18n.retryLater + ' ' + (wait / 1000) + 's (' + attempt + '/' + maxRetries + ')</span>');
                                    await sleep(wait);
                                }
                            }
                        }
                    }

                    if (isUploading) {
                        var finalParts = await getUploadedParts(file.name, file.size);
                        if (finalParts.length === 0) {
                            $('#' + barId).css('width', '100%').text('100%');
                            $('#' + statusId).html('<span style="color:#46b450;">✓ ' + i18n.doneReload + '</span>');
                            setTimeout(function() { location.reload(); }, 1200);
                        } else {
                            throw new Error(i18n.incomplete);
                        }
                    }
                } catch (error) {
                    $('#' + statusId).html('<span style="color:#d63638;">✗ ' + i18n.uploadFailed + '：' + $('<div/>').text(error.message || '').html() + '</span>');
                } finally {
                    isUploading = false;
                    $('#' + uploadBtnId).prop('disabled', false);
                    $('#' + cancelBtnId).hide();
                }
            }

            $('#' + uploadBtnId).on('click', function() {
                var file = document.getElementById(fileInputId).files[0];
                if (!file) { sbaToast(i18n.pickFile, 'error'); return; }
                if (!file.name.toLowerCase().endsWith('.xdb')) { sbaToast(i18n.onlyXdb, 'error'); return; }
                if (file.size <= 0) { sbaToast(i18n.emptyFile, 'error'); return; }
                uploadFileInChunks(file);
            });

            $('#' + cancelBtnId).on('click', async function() {
                if (!currentFile || !isUploading) return;
                if (confirm(i18n.confirmCancel)) {
                    isUploading = false;
                    $('#' + statusId).text(i18n.canceling);
                    try {
                        await cancelUpload(currentFile.name, currentFile.size);
                        $('#' + statusId).text(i18n.canceled);
                        setTimeout(function() { $('#' + progressDivId).hide(); }, 1800);
                    } catch (err) {
                        $('#' + statusId).text(i18n.cancelFailed + '：' + (err.message || ''));
                    }
                    $('#' + cancelBtnId).hide();
                    $('#' + uploadBtnId).prop('disabled', false);
                }
            });
        }

        createUploader('v4', 'sba-ip-v4-file', 'sba-upload-v4-btn', 'sba-cancel-upload-v4-btn', 'sba-upload-v4-progress', 'sba-upload-v4-bar', 'sba-upload-v4-status');
        createUploader('v6', 'sba-ip-v6-file', 'sba-upload-v6-btn', 'sba-cancel-upload-v6-btn', 'sba-upload-v6-progress', 'sba-upload-v6-bar', 'sba-upload-v6-status');
    });
    </script>
    <?php
}

add_action('wp_ajax_sba_upload_xdb_chunk', 'sba_ajax_upload_chunk');
add_action('wp_ajax_sba_upload_xdb_status', 'sba_ajax_upload_status');
add_action('wp_ajax_sba_upload_xdb_cancel', 'sba_ajax_upload_cancel');
add_action('wp_ajax_sba_delete_xdb', 'sba_ajax_delete_xdb');

function sba_ajax_delete_xdb() {
    sba_verify_admin_ajax();
    $type = sanitize_key((string)($_POST['type'] ?? ''));
    if (!in_array($type, ['v4', 'v6'], true)) {
        wp_send_json_error(__('无效的库类型', SBA_TEXT_DOMAIN));
    }
    $target = $type === 'v4' ? SBA_IP_V4_FILE : SBA_IP_V6_FILE;
    if (file_exists($target) && !@unlink($target)) {
        wp_send_json_error(__('文件删除失败，请检查目录权限', SBA_TEXT_DOMAIN));
    }
    update_option('sba_geo_cache_ver', (int)get_option('sba_geo_cache_ver', 1) + 1, false);
    wp_send_json_success();
}

function sba_ajax_upload_chunk() {
    if (!current_user_can('manage_options') || !check_ajax_referer('sba_upload_xdb', '_wpnonce', false)) {
        wp_send_json_error(__('权限或安全令牌无效', SBA_TEXT_DOMAIN), 403);
    }

    $type     = sanitize_key((string)($_POST['type'] ?? ''));
    $filename = sanitize_file_name((string)wp_unslash($_POST['filename'] ?? ''));
    $start    = isset($_POST['start']) ? (int)$_POST['start'] : -1;
    $end      = isset($_POST['end']) ? (int)$_POST['end'] : -1;
    $size     = isset($_POST['file_size']) ? (int)$_POST['file_size'] : 0;

    if (!in_array($type, ['v4', 'v6'], true)) {
        wp_send_json_error(__('无效的数据库类型', SBA_TEXT_DOMAIN));
    }
    if (strtolower(substr($filename, -4)) !== '.xdb') {
        wp_send_json_error(__('仅支持 .xdb 格式文件', SBA_TEXT_DOMAIN));
    }
    if ($size <= 0 || $size > 1024 * 1024 * 1024 || $start < 0 || $end <= $start || $end > $size) {
        wp_send_json_error(__('无效的分片区间参数', SBA_TEXT_DOMAIN));
    }
    if (empty($_FILES['file_chunk']) || $_FILES['file_chunk']['error'] !== UPLOAD_ERR_OK) {
        wp_send_json_error(__('分片文件接收异常，请重试', SBA_TEXT_DOMAIN));
    }
    if ((int)$_FILES['file_chunk']['size'] !== ($end - $start)) {
        wp_send_json_error(__('分片字节大小与声明区间不匹配', SBA_TEXT_DOMAIN));
    }

    $temp_dir = SBA_IP_DATA_DIR . 'upload_temp';
    if (!is_dir($temp_dir) && !wp_mkdir_p($temp_dir)) {
        wp_send_json_error(__('无法创建临时上传目录，请检查 wp-content/uploads 写入权限', SBA_TEXT_DOMAIN));
    }

    $task_id = md5($type . '|' . $filename . '|' . $size . '|' . get_current_user_id());
    $part_file = "$temp_dir/{$task_id}_{$start}_{$end}.part";
    if (!move_uploaded_file($_FILES['file_chunk']['tmp_name'], $part_file)) {
        wp_send_json_error(__('分片写入磁盘失败', SBA_TEXT_DOMAIN));
    }

    $meta_file = "$temp_dir/{$task_id}_meta.json";
    $meta = file_exists($meta_file)
        ? (json_decode((string)file_get_contents($meta_file), true) ?: [])
        : ['filename' => $filename, 'file_size' => $size, 'type' => $type, 'parts' => []];
    if (!isset($meta['parts']) || !is_array($meta['parts'])) $meta['parts'] = [];
    $meta['parts'][] = ['start' => $start, 'end' => $end];
    $meta['parts'] = array_values(array_unique($meta['parts'], SORT_REGULAR));
    file_put_contents($meta_file, wp_json_encode($meta), LOCK_EX);

    if (sba_is_range_covered($meta['parts'], $size)) {
        $final = $type === 'v4' ? SBA_IP_V4_FILE : SBA_IP_V6_FILE;
        $tmp_final = "$temp_dir/{$task_id}_merging.xdb";
        $handle = @fopen($tmp_final, 'wb');
        if (!$handle) {
            wp_send_json_error(__('无法创建合并临时文件', SBA_TEXT_DOMAIN));
        }

        usort($meta['parts'], static function ($a, $b) { return $a['start'] - $b['start']; });
        $merge_ok = true;
        foreach ($meta['parts'] as $part) {
            $p_path = "$temp_dir/{$task_id}_{$part['start']}_{$part['end']}.part";
            $p = @fopen($p_path, 'rb');
            if (!$p) {
                $merge_ok = false;
                break;
            }
            fseek($handle, (int)$part['start']);
            stream_copy_to_stream($p, $handle);
            fclose($p);
        }
        fclose($handle);

        if (!$merge_ok || @filesize($tmp_final) < 256) {
            @unlink($tmp_final);
            wp_send_json_error(__('分片合并失败，部分分片丢失，请重新上传', SBA_TEXT_DOMAIN));
        }

        // 若已加载官方 ip2region 类库，校验 XDB 文件完整性及 IPv4/IPv6 版本匹配
        if (SBA_USE_OFFICIAL) {
            $verify_err = \ip2region\xdb\Util::verifyFromFile($tmp_final);
            if ($verify_err !== null) {
                @unlink($tmp_final);
                wp_send_json_error(sprintf(__('XDB 文件校验失败：%s', SBA_TEXT_DOMAIN), $verify_err));
            }
            $header = \ip2region\xdb\Util::loadHeaderFromFile($tmp_final);
            if (is_array($header)) {
                try {
                    $ver = \ip2region\xdb\Util::versionFromHeader($header);
                    $expected_id = $type === 'v4' ? \ip2region\xdb\IPv4VersionNo : \ip2region\xdb\IPv6VersionNo;
                    if ($ver->id !== $expected_id) {
                        @unlink($tmp_final);
                        wp_send_json_error(sprintf(
                            __('文件类型不匹配：您正在上传 %s 库，但该文件实际为 %s 库。', SBA_TEXT_DOMAIN),
                            strtoupper($type),
                            $ver->name
                        ));
                    }
                } catch (\Throwable $e) {
                    @unlink($tmp_final);
                    wp_send_json_error(__('无法识别的 XDB 文件头：', SBA_TEXT_DOMAIN) . $e->getMessage());
                }
            }
        }

        // 原子替换目标文件，确保线上查询绝不会读到半成品文件
        if (!@rename($tmp_final, $final)) {
            if (!@copy($tmp_final, $final)) {
                @unlink($tmp_final);
                wp_send_json_error(__('替换目标数据库文件失败，请检查文件权限', SBA_TEXT_DOMAIN));
            }
            @unlink($tmp_final);
        }

        foreach ($meta['parts'] as $part) {
            @unlink("$temp_dir/{$task_id}_{$part['start']}_{$part['end']}.part");
        }
        @unlink($meta_file);
        @rmdir($temp_dir);

        // 递增归属地缓存版本号，让此前缓存的“未知”结果立即生效新库
        update_option('sba_geo_cache_ver', (int)get_option('sba_geo_cache_ver', 1) + 1, false);
        wp_send_json_success(['completed' => true, 'message' => __('上传并合并完成', SBA_TEXT_DOMAIN)]);
    }

    wp_send_json_success(['completed' => false, 'message' => __('分片接收成功', SBA_TEXT_DOMAIN)]);
}

function sba_ajax_upload_status() {
    if (!current_user_can('manage_options') || !check_ajax_referer('sba_upload_xdb', '_wpnonce', false)) {
        wp_send_json_error(__('权限或安全令牌无效', SBA_TEXT_DOMAIN), 403);
    }
    $type = sanitize_key((string)($_POST['type'] ?? ''));
    $filename = sanitize_file_name((string)wp_unslash($_POST['filename'] ?? ''));
    $size = (int)($_POST['file_size'] ?? 0);
    $temp_dir = SBA_IP_DATA_DIR . 'upload_temp';
    $task_id = md5($type . '|' . $filename . '|' . $size . '|' . get_current_user_id());
    $meta_file = "$temp_dir/{$task_id}_meta.json";
    $meta = file_exists($meta_file) ? (json_decode((string)file_get_contents($meta_file), true) ?: []) : [];
    // 只返回磁盘上真实存在的分片
    $valid_parts = [];
    if (!empty($meta['parts']) && is_array($meta['parts'])) {
        foreach ($meta['parts'] as $part) {
            $p_path = "$temp_dir/{$task_id}_{$part['start']}_{$part['end']}.part";
            if (file_exists($p_path)) $valid_parts[] = $part;
        }
    }
    wp_send_json_success(['parts' => $valid_parts]);
}

function sba_ajax_upload_cancel() {
    if (!current_user_can('manage_options') || !check_ajax_referer('sba_upload_xdb', '_wpnonce', false)) {
        wp_send_json_error(__('权限或安全令牌无效', SBA_TEXT_DOMAIN), 403);
    }
    $type = sanitize_key((string)($_POST['type'] ?? ''));
    $filename = sanitize_file_name((string)wp_unslash($_POST['filename'] ?? ''));
    $size = (int)($_POST['file_size'] ?? 0);
    $temp_dir = SBA_IP_DATA_DIR . 'upload_temp';
    $task_id = md5($type . '|' . $filename . '|' . $size . '|' . get_current_user_id());
    $files = @glob("$temp_dir/{$task_id}_*");
    if (is_array($files)) {
        foreach ($files as $f) @unlink($f);
    }
    wp_send_json_success();
}

function sba_is_range_covered($parts, $size) {
    if (empty($parts) || $size <= 0) return false;
    usort($parts, static function ($a, $b) { return $a['start'] - $b['start']; });
    $covered = 0;
    foreach ($parts as $p) {
        if ((int)$p['start'] > $covered) return false;
        $covered = max($covered, (int)$p['end']);
    }
    return $covered >= $size;
}

// ==================== SMTP 邮件设置（保护特殊字符密码、修复 none 加密 AutoTLS、防错误 XSS） ====================
function sba_smtp_page() {
    if (!current_user_can('manage_options')) wp_die(esc_html__('权限不足', SBA_TEXT_DOMAIN));
    $opts = get_option('sba_smtp_settings', []);
    if (!is_array($opts)) $opts = [];

    if (isset($_POST['smtp_save']) && check_admin_referer('sba_smtp_save')) {
        $raw_pass = isset($_POST['smtp_password']) ? str_replace(["\r", "\n"], '', (string)wp_unslash($_POST['smtp_password'])) : '';
        $clear_pass = !empty($_POST['smtp_clear_password']);
        if ($clear_pass) {
            $saved_pass = '';
        } elseif ($raw_pass !== '') {
            $saved_pass = $raw_pass;
        } else {
            // 留空时保留原有密码，避免修改发件人或端口时误清空密码
            $saved_pass = (string)($opts['smtp_password'] ?? '');
        }

        $enc = sanitize_key((string)($_POST['smtp_encryption'] ?? 'tls'));
        if (!in_array($enc, ['none', 'tls', 'ssl'], true)) $enc = 'tls';

        $new = [
            'smtp_host'       => sanitize_text_field(trim((string)wp_unslash($_POST['smtp_host'] ?? ''))),
            'smtp_port'       => max(1, min(65535, (int)($_POST['smtp_port'] ?? 587))),
            'smtp_encryption' => $enc,
            'smtp_auth'       => isset($_POST['smtp_auth']) ? 1 : 0,
            'smtp_username'   => sanitize_text_field(trim((string)wp_unslash($_POST['smtp_username'] ?? ''))),
            'smtp_password'   => $saved_pass,
            'from_email'      => sanitize_email(trim((string)wp_unslash($_POST['from_email'] ?? ''))),
            'from_name'       => sanitize_text_field(trim((string)wp_unslash($_POST['from_name'] ?? ''))),
        ];
        update_option('sba_smtp_settings', $new, false);
        echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__('SMTP 设置已保存。', SBA_TEXT_DOMAIN) . '</p></div>';
        $opts = $new;
    }

    if (isset($_POST['test_email']) && check_admin_referer('sba_smtp_save')) {
        $to = sanitize_email(trim((string)wp_unslash($_POST['test_to'] ?? '')));
        if ($to && is_email($to)) {
            $mail_error = '';
            $capture_error = static function ($wp_error) use (&$mail_error) {
                if (is_wp_error($wp_error)) {
                    $mail_error = $wp_error->get_error_message();
                }
            };
            add_action('wp_mail_failed', $capture_error);
            global $phpmailer;
            $result = wp_mail(
                $to,
                sprintf(__('SMTP 测试邮件 - %s', SBA_TEXT_DOMAIN), get_bloginfo('name')),
                __('这是一封测试邮件，确认您的 SMTP 配置正确。', SBA_TEXT_DOMAIN)
            );
            remove_action('wp_mail_failed', $capture_error);

            if ($result) {
                echo '<div class="notice notice-success is-dismissible"><p>' . esc_html(sprintf(__('测试邮件已发送到 %s，请检查收件箱。', SBA_TEXT_DOMAIN), $to)) . '</p></div>';
            } else {
                $err_detail = $mail_error !== '' ? $mail_error : (isset($phpmailer->ErrorInfo) && $phpmailer->ErrorInfo !== '' ? $phpmailer->ErrorInfo : __('未知错误', SBA_TEXT_DOMAIN));
                echo '<div class="notice notice-error is-dismissible"><p>' . esc_html(sprintf(__('测试邮件发送失败：%s', SBA_TEXT_DOMAIN), $err_detail)) . '</p></div>';
            }
        } else {
            echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__('请输入有效的测试邮箱地址。', SBA_TEXT_DOMAIN) . '</p></div>';
        }
    }

    $has_password = !empty($opts['smtp_password']);
    ?>
    <div class="wrap sba-wrap">
        <h1><?php esc_html_e('📧 SMTP 邮件设置', SBA_TEXT_DOMAIN); ?></h1>
        <div class="sba-grid">
            <div class="sba-card">
                <h3><?php esc_html_e('服务器参数', SBA_TEXT_DOMAIN); ?></h3>
                <form method="post">
                    <?php wp_nonce_field('sba_smtp_save'); ?>
                    <table class="form-table">
                        <tr>
                            <th><label for="smtp_host"><?php esc_html_e('SMTP 主机', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="text" id="smtp_host" name="smtp_host" value="<?php echo esc_attr($opts['smtp_host'] ?? ''); ?>" class="regular-text" placeholder="smtp.gmail.com"></td>
                        </tr>
                        <tr>
                            <th><label for="smtp_port"><?php esc_html_e('端口', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="number" id="smtp_port" name="smtp_port" min="1" max="65535" value="<?php echo esc_attr($opts['smtp_port'] ?? 587); ?>" class="small-text"> <small class="description"><?php esc_html_e('常用：587 (TLS) 或 465 (SSL)', SBA_TEXT_DOMAIN); ?></small></td>
                        </tr>
                        <tr>
                            <th><label for="smtp_encryption"><?php esc_html_e('加密方式', SBA_TEXT_DOMAIN); ?></label></th>
                            <td>
                                <select id="smtp_encryption" name="smtp_encryption">
                                    <option value="none" <?php selected($opts['smtp_encryption'] ?? 'tls', 'none'); ?>><?php esc_html_e('无', SBA_TEXT_DOMAIN); ?></option>
                                    <option value="tls" <?php selected($opts['smtp_encryption'] ?? 'tls', 'tls'); ?>>TLS (STARTTLS)</option>
                                    <option value="ssl" <?php selected($opts['smtp_encryption'] ?? 'tls', 'ssl'); ?>>SSL (SMTPS)</option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="smtp_auth"><?php esc_html_e('启用认证', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><label><input type="checkbox" id="smtp_auth" name="smtp_auth" value="1" <?php checked($opts['smtp_auth'] ?? 1, 1); ?>> <?php esc_html_e('通常需要勾选', SBA_TEXT_DOMAIN); ?></label></td>
                        </tr>
                        <tr>
                            <th><label for="smtp_username"><?php esc_html_e('用户名', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="text" id="smtp_username" name="smtp_username" autocomplete="off" value="<?php echo esc_attr($opts['smtp_username'] ?? ''); ?>" class="regular-text"></td>
                        </tr>
                        <tr>
                            <th><label for="smtp_password"><?php esc_html_e('密码 / 授权码', SBA_TEXT_DOMAIN); ?></label></th>
                            <td>
                                <input type="password" id="smtp_password" name="smtp_password" autocomplete="new-password" value="" class="regular-text" placeholder="<?php echo esc_attr($has_password ? __('已安全保存，留空则保持不变', SBA_TEXT_DOMAIN) : __('请输入 SMTP 密码或应用专用授权码', SBA_TEXT_DOMAIN)); ?>">
                                <?php if ($has_password): ?>
                                    <br><label style="margin-top:4px;display:inline-block;"><input type="checkbox" name="smtp_clear_password" value="1"> <small><?php esc_html_e('清空已保存的密码', SBA_TEXT_DOMAIN); ?></small></label>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="from_email"><?php esc_html_e('发件人邮箱', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="email" id="from_email" name="from_email" value="<?php echo esc_attr($opts['from_email'] ?? ''); ?>" class="regular-text" placeholder="<?php esc_attr_e('留空则使用 WordPress 默认', SBA_TEXT_DOMAIN); ?>"></td>
                        </tr>
                        <tr>
                            <th><label for="from_name"><?php esc_html_e('发件人名称', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="text" id="from_name" name="from_name" value="<?php echo esc_attr($opts['from_name'] ?? ''); ?>" class="regular-text" placeholder="<?php esc_attr_e('例如：网站名称', SBA_TEXT_DOMAIN); ?>"></td>
                        </tr>
                    </table>
                    <?php submit_button(__('保存设置', SBA_TEXT_DOMAIN), 'primary', 'smtp_save'); ?>
                </form>
            </div>

            <div class="sba-card">
                <h3><?php esc_html_e('📨 测试邮件发送', SBA_TEXT_DOMAIN); ?></h3>
                <p class="description"><?php esc_html_e('保存左侧配置后，发送一封测试邮件以验证连通性（含 15 秒超时保护）。', SBA_TEXT_DOMAIN); ?></p>
                <form method="post">
                    <?php wp_nonce_field('sba_smtp_save'); ?>
                    <table class="form-table">
                        <tr>
                            <th><label for="test_to"><?php esc_html_e('接收测试邮箱', SBA_TEXT_DOMAIN); ?></label></th>
                            <td><input type="email" id="test_to" name="test_to" class="regular-text" value="<?php echo esc_attr(get_option('admin_email')); ?>" placeholder="your@email.com"></td>
                        </tr>
                    </table>
                    <?php submit_button(__('发送测试邮件', SBA_TEXT_DOMAIN), 'secondary', 'test_email'); ?>
                </form>
            </div>
        </div>
    </div>
    <?php
}

add_action('phpmailer_init', 'sba_smtp_phpmailer_init');
function sba_smtp_phpmailer_init($phpmailer) {
    $opts = get_option('sba_smtp_settings', []);
    if (!is_array($opts) || empty($opts['smtp_host'])) return;

    $phpmailer->isSMTP();
    $phpmailer->Host     = $opts['smtp_host'];
    $phpmailer->Port     = (int)($opts['smtp_port'] ?? 587);
    $phpmailer->Timeout  = 15;
    $phpmailer->SMTPAuth = !empty($opts['smtp_auth']);

    $enc = strtolower((string)($opts['smtp_encryption'] ?? 'tls'));
    if ($enc === 'tls') {
        $phpmailer->SMTPSecure  = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
        $phpmailer->SMTPAutoTLS = true;
    } elseif ($enc === 'ssl') {
        $phpmailer->SMTPSecure  = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_SMTPS;
        $phpmailer->SMTPAutoTLS = false;
    } else {
        $phpmailer->SMTPSecure  = '';
        $phpmailer->SMTPAutoTLS = false;
    }

    if ($phpmailer->SMTPAuth && !empty($opts['smtp_username']) && isset($opts['smtp_password']) && $opts['smtp_password'] !== '') {
        $phpmailer->Username = $opts['smtp_username'];
        $phpmailer->Password = $opts['smtp_password'];
    }

    $from_email = !empty($opts['from_email']) ? $opts['from_email'] : get_option('admin_email');
    $from_name  = !empty($opts['from_name']) ? $opts['from_name'] : get_bloginfo('name');
    if (is_email($from_email)) {
        try {
            $phpmailer->setFrom($from_email, $from_name, false);
        } catch (\Throwable $e) {
            error_log('SBA SMTP setFrom 异常: ' . $e->getMessage());
        }
    }
}

// ==================== 侧边栏统计短代码与小工具短代码支持（60 秒整块缓存，百万级 0 额外 SQL） ====================
add_shortcode('sba_stats', function () {
    $cache_key = 'stats_card_html';
    if (sba_has_ram_cache()) {
        $cached = sba_ram_get($cache_key, $found);
        if ($found && is_string($cached) && $cached !== '') return $cached;
    } else {
        $cached = get_transient('sba_' . $cache_key);
        if (is_string($cached) && $cached !== '') return $cached;
    }

    $today = current_time('Y-m-d');
    $online = sba_get_online_count();
    $uv = sba_get_uv($today);
    $pv = sba_get_pv($today);
    $html = '<div class="sba-sidebar-card" style="padding:15px;background:#fff;border:1px solid #e5e7eb;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,0.08);font-family:monospace;font-size:13px;line-height:2;">'
        . '<div style="display:flex;justify-content:space-between;border-bottom:1px solid #f3f4f6;padding-bottom:5px;margin-bottom:5px;"><span>● ' . esc_html__('当前在线', SBA_TEXT_DOMAIN) . '</span><strong style="color:#10b981;">' . number_format($online) . '</strong></div>'
        . '<div style="display:flex;justify-content:space-between;border-bottom:1px solid #f3f4f6;padding-bottom:5px;margin-bottom:5px;"><span>📈 ' . esc_html__('今日访客', SBA_TEXT_DOMAIN) . '</span><strong style="color:#3b82f6;">' . number_format($uv) . '</strong></div>'
        . '<div style="display:flex;justify-content:space-between;"><span>🔥 ' . esc_html__('今日浏览', SBA_TEXT_DOMAIN) . '</span><strong style="color:#8b5cf6;">' . number_format($pv) . '</strong></div>'
        . '</div>';

    if (sba_has_ram_cache()) {
        sba_ram_set($cache_key, $html, 60);
    } else {
        set_transient('sba_' . $cache_key, $html, 60);
    }
    return $html;
});

// 同时开启“文本”与“自定义 HTML”小工具的短代码解析，确保 README 部署方式开箱即用
add_filter('widget_text', 'do_shortcode');
add_filter('widget_custom_html_content', 'do_shortcode');

// ==================== SSRF 出站安全防御（修复直接 IP 绕过 & HTTPS/SNI 损坏，使用 CURLOPT_RESOLVE 绑定） ====================
add_filter('pre_http_request', 'sba_outbound_ssrf_filter', 10, 3);
function sba_outbound_ssrf_filter($preempt, $args, $url) {
    if ($preempt !== false) return $preempt;

    $parts  = @parse_url((string)$url);
    if (!is_array($parts)) return $preempt;

    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    $raw_host = strtolower((string)($parts['host'] ?? ''));
    $host = trim($raw_host, '[]');
    if ($host === '') return $preempt;

    if (!in_array($scheme, ['http', 'https'], true)) {
        sba_ssrf_log_and_block("非法协议: $scheme", $url);
        return new WP_Error('sba_ssrf_blocked', __('🛡️ SBA 系统安全限制：仅允许 HTTP/HTTPS 协议。', SBA_TEXT_DOMAIN));
    }

    $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);

    // 智能放行本站自身回环与 Docker 内部 WP 核心回环（兼容反代 HTTPS 终止后容器内 80/8080 端口回环），严格封锁云元数据及高危内网端口（Redis 6379 / Docker 2375 等）
    $site_parts = @parse_url(home_url());
    $site_host  = strtolower(trim((string)($site_parts['host'] ?? ''), '[]'));
    $site_port  = isset($site_parts['port']) ? (int)$site_parts['port'] : (strtolower((string)($site_parts['scheme'] ?? 'http')) === 'https' ? 443 : 80);
    $server_port = isset($_SERVER['SERVER_PORT']) ? (int)$_SERVER['SERVER_PORT'] : 0;
    $allowed_web_ports = array_values(array_unique(array_filter([80, 443, 8080, 8443, $site_port, ($server_port >= 80 && $server_port <= 65535 ? $server_port : 0)])));
    $is_web_port = in_array($port, $allowed_web_ports, true);
    $path = (string)($parts['path'] ?? '');
    $is_wp_core_path = (strpos($path, 'wp-cron.php') !== false || strpos($path, 'admin-ajax.php') !== false || strpos($path, 'wp-json/') !== false);
    $trust_internal = (int)sba_get_option('trust_internal_ip', 1) === 1;

    // 1. 请求本站域名且为合法 Web 端口：直接放行（修复反代 443 -> 容器 80 回环触发 172.x SSRF 误拦截）
    if ($host === $site_host && $is_web_port) {
        return $preempt;
    }
    // 2. 本机/容器内网地址请求 WP 核心回环端点（排除 169.254.0.0/16 云元数据段与非 Web 端口）
    $is_link_local = sba_ip_in_cidr_list($host, ['169.254.0.0/16', 'fe80::/10']);
    if ($is_web_port && $is_wp_core_path && !$is_link_local) {
        if (in_array($host, ['localhost', '127.0.0.1', '::1'], true) || ($trust_internal && filter_var($host, FILTER_VALIDATE_IP) && sba_is_internal_ip($host))) {
            return $preempt;
        }
    }

    $ips = sba_get_dns_records($host);
    if (empty($ips)) {
        sba_ssrf_log_and_block("域名无法解析或非法主机: $host", $url);
        return new WP_Error('sba_ssrf_blocked', __('🛡️ SBA 系统安全限制：目标主机无法解析。', SBA_TEXT_DOMAIN));
    }

    // 3. Docker Compose 服务名（如 http://wordpress/wp-cron.php）解析到 172.16/12、10/8、192.168/16 等私有网段（绝不放行 169.254 云元数据）
    if ($trust_internal && $is_web_port && $is_wp_core_path) {
        $all_safe_docker_ips = true;
        foreach ($ips as $rip) {
            if (!sba_is_internal_ip($rip) || sba_ip_in_cidr_list($rip, ['169.254.0.0/16', 'fe80::/10'])) {
                $all_safe_docker_ips = false;
                break;
            }
        }
        if ($all_safe_docker_ips) {
            return $preempt;
        }
    }

    $whitelist = sba_parse_list(sba_get_option('outbound_whitelist', ''));
    $default_blacklist = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
        '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
        '::/128', '::1', 'fc00::/7', 'fe80::/10',
    ];
    $blacklist = array_merge($default_blacklist, sba_parse_list(sba_get_option('ssrf_blacklist', '')));

    $pinned_v4 = '';
    $pinned_v6 = '';
    foreach ($ips as $resolved_ip) {
        if (!sba_ip_in_cidr_list($resolved_ip, $whitelist) && sba_ip_in_cidr_list($resolved_ip, $blacklist)) {
            sba_ssrf_log_and_block("禁止访问内网/敏感 IP: $resolved_ip", $url);
            return new WP_Error('sba_ssrf_blocked', __('🛡️ SBA 系统安全限制：禁止访问内部网络资源。', SBA_TEXT_DOMAIN));
        }
        if (filter_var($resolved_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if ($pinned_v4 === '') $pinned_v4 = $resolved_ip;
        } elseif ($pinned_v6 === '') {
            $pinned_v6 = $resolved_ip;
        }
    }

    // 优先绑定 IPv4（避免无公网 IPv6 路由的服务器因绑定 IPv6 超时）；纯 IPv6 时按 libcurl 规范用方括号包裹
    $pinned_ip = $pinned_v4 !== '' ? $pinned_v4 : ($pinned_v6 !== '' ? '[' . $pinned_v6 . ']' : '');

    // DNS Rebinding 防护：通过 cURL CURLOPT_RESOLVE 锁定已校验 IP，完整保留原始域名以兼容 HTTPS SNI 与证书校验
    if ((int)sba_get_option('ssrf_prevent_dns_rebind', 1) === 1 && $pinned_ip !== '' && !filter_var($host, FILTER_VALIDATE_IP) && extension_loaded('curl')) {
        $resolve_entry = $host . ':' . $port . ':' . $pinned_ip;
        $pin_callback = null;
        $cleanup_callback = null;
        $pin_callback = static function ($handle, $r, $req_url) use ($resolve_entry, $url, &$pin_callback, &$cleanup_callback) {
            if ($req_url === $url && defined('CURLOPT_RESOLVE')) {
                @curl_setopt($handle, CURLOPT_RESOLVE, [$resolve_entry]);
                remove_action('http_api_curl', $pin_callback, 10);
                if ($cleanup_callback) remove_action('http_api_debug', $cleanup_callback, 10);
            }
        };
        $cleanup_callback = static function ($response, $context, $class, $parsed_args, $req_url) use ($url, &$pin_callback, &$cleanup_callback) {
            if ($req_url === $url) {
                if ($pin_callback) remove_action('http_api_curl', $pin_callback, 10);
                remove_action('http_api_debug', $cleanup_callback, 10);
            }
        };
        add_action('http_api_curl', $pin_callback, 10, 3);
        add_action('http_api_debug', $cleanup_callback, 10, 5);
    }

    return $preempt;
}

function sba_get_dns_records($host) {
    static $cache = [];
    $clean_host = strtolower(trim((string)$host, "[] \t\n\r"));
    if ($clean_host === '') return [];
    if (isset($cache[$clean_host])) return $cache[$clean_host];

    // 关键修复：若目标本身就是 IPv4/IPv6 地址，直接返回，彻底堵住直接访问 169.254.169.254 等内网 IP 绕过
    if (filter_var($clean_host, FILTER_VALIDATE_IP)) {
        return $cache[$clean_host] = [$clean_host];
    }

    // 拦截十进制/十六进制/八进制等变形 IP（如 2130706433 / 0x7f000001）
    $long = ip2long($clean_host);
    if ($long !== false) {
        return $cache[$clean_host] = [long2ip($long)];
    }

    $ips = [];
    $records = @dns_get_record($clean_host, DNS_A | DNS_AAAA);
    if (is_array($records)) {
        foreach ($records as $rec) {
            if (($rec['type'] ?? '') === 'A' && !empty($rec['ip']) && filter_var($rec['ip'], FILTER_VALIDATE_IP)) {
                $ips[] = $rec['ip'];
            } elseif (($rec['type'] ?? '') === 'AAAA' && !empty($rec['ipv6']) && filter_var($rec['ipv6'], FILTER_VALIDATE_IP)) {
                $ips[] = $rec['ipv6'];
            }
        }
    }

    if (empty($ips)) {
        $ip = @gethostbyname($clean_host);
        if ($ip && $ip !== $clean_host && filter_var($ip, FILTER_VALIDATE_IP)) {
            $ips[] = $ip;
        }
    }

    if (count($cache) > 128) $cache = [];
    return $cache[$clean_host] = array_values(array_unique($ips));
}

function sba_ssrf_log_and_block($reason, $url) {
    $ip = sba_get_ip();
    sba_record_block_log($ip, 'SSRF: ' . $reason, (string)$url);
    error_log("[SBA SSRF Blocked] $reason | URL: $url | Requester IP: " . $ip);
}

// ==================== 应急加白前台提示 ====================
add_action('wp_footer', 'sba_whitelist_notice');
function sba_whitelist_notice() {
    if (isset($_GET['sba_msg']) && $_GET['sba_msg'] === 'whitelisted') {
        $msg = __('✅ 您的 IP 已成功加入白名单，所有拦截已解除。', SBA_TEXT_DOMAIN);
        echo '<script>
            (function() {
                var msg = ' . wp_json_encode($msg) . ';
                var showNotice = function() {
                    var el = document.createElement("div");
                    el.textContent = msg;
                    el.style.cssText = "position:fixed;top:20px;left:50%;transform:translateX(-50%);z-index:999999;background:#1d2327;color:#fff;padding:12px 20px;border-radius:12px;font-size:14px;box-shadow:0 8px 24px rgba(0,0,0,0.22);border-left:4px solid #28cd41;max-width:90vw;text-align:center;";
                    document.body.appendChild(el);
                    setTimeout(function() { if (el.parentNode) el.parentNode.removeChild(el); }, 4500);
                    if (window.history && window.history.replaceState) {
                        var url = new URL(window.location.href);
                        url.searchParams.delete("sba_msg");
                        window.history.replaceState({}, document.title, url.toString());
                    }
                };
                if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", showNotice);
                else showNotice();
            })();
        </script>';
    }
}
