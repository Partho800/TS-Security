<?php
/*
Plugin Name: TS Security
Plugin URI: https://techsoulbd.com/
Description: Safely cleans all blog posts from the database, blocks spam, disables comments, protects XML-RPC, and hides the WordPress admin login URL.
Version: 1.4
Author: Raju
Author URI: https://pnscodebd.vercel.app/
License: GPL2
*/

if (!defined('ABSPATH')) {
    exit; // Exit if accessed directly
}

// Register activation hook to set default options
if (function_exists('register_activation_hook')) {
    register_activation_hook(__FILE__, 'ts_sccb_activate_plugin');
}

if (!function_exists('ts_sccb_activate_plugin')) {
    function ts_sccb_activate_plugin() {
        if (get_option('ts_sccb_login_slug') === false) {
            update_option('ts_sccb_login_slug', 'dashboard');
        }
    }
}

// ==========================================
// 1. CONDITIONAL COMMENT BLOCKER
// ==========================================
if (get_option('ts_sccb_block_comments', 'yes') === 'yes') {
    add_action('admin_init', 'ts_sccb_disable_comments_admin_init');
    add_filter('comments_open', '__return_false', 20, 2);
    add_filter('pings_open', '__return_false', 20, 2);
    add_filter('comments_array', '__return_empty_array', 10, 2);
    add_action('admin_menu', 'ts_sccb_remove_comments_menu');
    add_action('wp_before_admin_bar_render', 'ts_sccb_remove_admin_bar_comments');
}

if (!function_exists('ts_sccb_disable_comments_admin_init')) {
    function ts_sccb_disable_comments_admin_init() {
        global $pagenow;
        if ($pagenow === 'edit-comments.php') {
            wp_safe_redirect(admin_url());
            exit;
        }
        remove_meta_box('dashboard_recent_comments', 'dashboard', 'normal');
        foreach (get_post_types() as $post_type) {
            if (post_type_supports($post_type, 'comments')) {
                remove_post_type_support($post_type, 'comments');
                remove_post_type_support($post_type, 'trackbacks');
            }
        }
    }
}

if (!function_exists('ts_sccb_remove_comments_menu')) {
    function ts_sccb_remove_comments_menu() {
        remove_menu_page('edit-comments.php');
    }
}

if (!function_exists('ts_sccb_remove_admin_bar_comments')) {
    function ts_sccb_remove_admin_bar_comments() {
        global $wp_admin_bar;
        $wp_admin_bar->remove_menu('comments');
    }
}


// ==========================================
// 2. SECURITY SHIELDS: XML-RPC & ANTI-SPAM POST
// ==========================================

// XML-RPC Blocker
if (get_option('ts_sccb_block_xmlrpc', 'yes') === 'yes') {
    add_filter('xmlrpc_enabled', '__return_false');
}

// Anti-Spam Post Shield (Block new blog posts creation)
if (get_option('ts_sccb_block_posts', 'yes') === 'yes') {
    add_filter('wp_insert_post_data', 'ts_sccb_prevent_spam_post_insertion', 99, 2);
}

if (!function_exists('ts_sccb_prevent_spam_post_insertion')) {
    function ts_sccb_prevent_spam_post_insertion($data, $postarr) {
        if (isset($data['post_type']) && $data['post_type'] === 'post') {
            $is_new = empty($postarr['ID']) || (get_post_status($postarr['ID']) === 'auto-draft');
            if ($is_new && !in_array($data['post_status'], array('auto-draft', 'trash'))) {
                $data['post_status'] = 'trash';
                $data['post_title'] = '[BLOCKED SPAM] ' . $data['post_title'];
            }
        }
        return $data;
    }
}

// Unauthenticated REST API Blocker
add_filter('rest_authentication_errors', 'ts_sccb_restrict_rest_api');
if (!function_exists('ts_sccb_restrict_rest_api')) {
    function ts_sccb_restrict_rest_api($result) {
        if (!empty($result)) {
            return $result;
        }
        if (!is_user_logged_in() && isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
            return new WP_Error('rest_forbidden', 'Remote publishing is disabled.', array('status' => 403));
        }
        return $result;
    }
}


// ==========================================
// 3. CUSTOM LOGIN URL SHIELD (WPS HIDE LOGIN ALTERNATIVE)
// ==========================================
if (!function_exists('ts_sccb_is_custom_login_request')) {
    function ts_sccb_is_custom_login_request($slug) {
        if (empty($slug)) {
            return false;
        }

        $request_uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
        $request_path = trim((string) parse_url($request_uri, PHP_URL_PATH), '/');

        // Handle site in subdirectory (e.g. /Test/)
        $base_path = trim((string) parse_url(home_url(), PHP_URL_PATH), '/');
        if (!empty($base_path)) {
            if ($request_path === $base_path) {
                $request_path = '';
            } elseif (strpos($request_path, $base_path . '/') === 0) {
                $request_path = trim(substr($request_path, strlen($base_path)), '/');
            }
        }

        // Handle PATHINFO permalinks (/index.php/slug)
        if (strpos($request_path, 'index.php/') === 0) {
            $request_path = trim(substr($request_path, strlen('index.php/')), '/');
        }

        if ($request_path === $slug) {
            return true;
        }

        // Fallback for Plain permalinks (/?slug)
        if (!get_option('permalink_structure') && isset($_GET[$slug])) {
            return true;
        }

        return false;
    }
}

add_action('plugins_loaded', 'ts_sccb_detect_custom_login');
if (!function_exists('ts_sccb_detect_custom_login')) {
    function ts_sccb_detect_custom_login() {
        $slug = get_option('ts_sccb_login_slug', 'dashboard');
        if (empty($slug)) {
            return;
        }

        if (ts_sccb_is_custom_login_request($slug)) {
            if (!defined('TS_SCCB_CUSTOM_LOGIN')) {
                define('TS_SCCB_CUSTOM_LOGIN', true);
            }
            $GLOBALS['pagenow'] = 'wp-login.php';
        }
    }
}

add_action('wp_loaded', 'ts_sccb_serve_custom_login');
if (!function_exists('ts_sccb_serve_custom_login')) {
    function ts_sccb_serve_custom_login() {
        if (defined('TS_SCCB_CUSTOM_LOGIN') && TS_SCCB_CUSTOM_LOGIN) {
            global $user_login, $error, $errors, $interim_login, $action, $redirect_to, $requested_redirect_to, $shake_error_codes, $wp_error, $pagenow;
            $pagenow = 'wp-login.php';
            status_header(200);
            @require_once ABSPATH . 'wp-login.php';
            exit;
        }
    }
}

add_action('init', 'ts_sccb_hide_login_init');
if (!function_exists('ts_sccb_hide_login_init')) {
    function ts_sccb_hide_login_init() {
        $slug = get_option('ts_sccb_login_slug', 'dashboard');
        if (empty($slug)) {
            return;
        }

        // Block direct access to wp-admin for unauthenticated users, sending them to 404
        $is_admin = is_admin();
        $is_ajax = defined('DOING_AJAX') && DOING_AJAX;
        $is_cron = defined('DOING_CRON') && DOING_CRON;
        $script_name = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '';
        $is_admin_post = (strpos($script_name, 'wp-admin/admin-post.php') !== false);

        if ($is_admin && !$is_ajax && !$is_cron && !$is_admin_post && !is_user_logged_in()) {
            wp_safe_redirect(home_url('404'));
            exit;
        }
    }
}

add_action('login_init', 'ts_sccb_login_init_check');
if (!function_exists('ts_sccb_login_init_check')) {
    function ts_sccb_login_init_check() {
        $slug = get_option('ts_sccb_login_slug', 'dashboard');
        if (empty($slug)) {
            return;
        }

        // Allow requests served via the custom login slug
        if (defined('TS_SCCB_CUSTOM_LOGIN') && TS_SCCB_CUSTOM_LOGIN) {
            return;
        }

        // Skip redirect check if this is an AJAX validation request
        $is_ajax = defined('DOING_AJAX') && DOING_AJAX;
        if ($is_ajax) {
            return;
        }

        // Allow password reset and postpass validation actions
        $action = isset($_GET['action']) ? $_GET['action'] : '';
        if (in_array($action, array('rp', 'resetpass', 'postpass', 'confirmaction'), true)) {
            return;
        }

        wp_safe_redirect(home_url('404'));
        exit;
    }
}

if (!function_exists('ts_sccb_replace_login_url')) {
    function ts_sccb_replace_login_url($url) {
        $slug = get_option('ts_sccb_login_slug', 'dashboard');
        if (empty($slug) || strpos($url, 'wp-login.php') === false) {
            return $url;
        }

        if (get_option('permalink_structure')) {
            return str_replace('wp-login.php', $slug, $url);
        }

        if (strpos($url, 'wp-login.php?') !== false) {
            return str_replace('wp-login.php?', '?' . $slug . '&', $url);
        }

        return str_replace('wp-login.php', '?' . $slug, $url);
    }
}

add_filter('site_url', 'ts_sccb_filter_site_url', 10, 4);
if (!function_exists('ts_sccb_filter_site_url')) {
    function ts_sccb_filter_site_url($url, $path, $scheme, $blog_id = null) {
        return ts_sccb_replace_login_url($url);
    }
}

add_filter('network_site_url', 'ts_sccb_filter_network_site_url', 10, 3);
if (!function_exists('ts_sccb_filter_network_site_url')) {
    function ts_sccb_filter_network_site_url($url, $path, $scheme) {
        return ts_sccb_replace_login_url($url);
    }
}

add_filter('wp_redirect', 'ts_sccb_filter_wp_redirect', 10, 2);
if (!function_exists('ts_sccb_filter_wp_redirect')) {
    function ts_sccb_filter_wp_redirect($location, $status) {
        return ts_sccb_replace_login_url($location);
    }
}

add_filter('login_url', 'ts_sccb_filter_login_url', 99, 3);
if (!function_exists('ts_sccb_filter_login_url')) {
    function ts_sccb_filter_login_url($login_url, $redirect, $force_reauth) {
        $slug = get_option('ts_sccb_login_slug', 'dashboard');
        if (!empty($slug)) {
            $login_url = get_option('permalink_structure') ? site_url($slug) : site_url('?' . $slug);
            if (!empty($redirect)) {
                $login_url = add_query_arg('redirect_to', urlencode($redirect), $login_url);
            }
        }
        return $login_url;
    }
}


// ==========================================
// 4. ADMIN MENU & DASHBOARD PAGE
// ==========================================

add_action('admin_menu', 'ts_sccb_register_admin_menu');
if (!function_exists('ts_sccb_register_admin_menu')) {
    function ts_sccb_register_admin_menu() {
        add_menu_page(
            'TS Security',
            'TS Security',
            'manage_options',
            'ts-blog-cleaner',
            'ts_sccb_render_admin_page',
            'dashicons-shield',
            65
        );
    }
}

add_action('admin_enqueue_scripts', 'ts_sccb_enqueue_assets');
if (!function_exists('ts_sccb_enqueue_assets')) {
    function ts_sccb_enqueue_assets($hook) {
        if ($hook !== 'toplevel_page_ts-blog-cleaner') {
            return;
        }
        wp_enqueue_style(
            'ts-sccb-admin-style',
            plugin_dir_url(__FILE__) . 'assets/css/admin-style.css',
            array(),
            '2.2.0'
        );
        wp_enqueue_script(
            'ts-sccb-admin-script',
            plugin_dir_url(__FILE__) . 'assets/js/admin-script.js',
            array('jquery'),
            '2.2.0',
            true
        );
        wp_localize_script('ts-sccb-admin-script', 'ts_sccb_ajax', array(
            'ajax_url' => admin_url('admin-ajax.php'),
            'nonce'    => wp_create_nonce('ts_sccb_nonce')
        ));
    }
}

if (!function_exists('ts_sccb_render_admin_page')) {
    function ts_sccb_render_admin_page() {
        global $wpdb;
        
        // Count posts of type 'post'
        $post_counts = wp_count_posts('post');
        $total_posts = 0;
        foreach ($post_counts as $status => $qty) {
            $total_posts += $qty;
        }
        
        // Check status options
        $comments_blocked = (get_option('ts_sccb_block_comments', 'yes') === 'yes');
        $xmlrpc_blocked = (get_option('ts_sccb_block_xmlrpc', 'yes') === 'yes');
        $posts_blocked = (get_option('ts_sccb_block_posts', 'yes') === 'yes');
        $saved_slug = get_option('ts_sccb_login_slug', 'dashboard');
        $has_slug = !empty($saved_slug);
        ?>
        <div class="wrap ts-sccb-wrap">
            <div id="ts-sccb-toast-container"></div>

            <div class="ts-sccb-container">
                <header class="ts-sccb-header">
                    <div class="ts-sccb-header-flex">
                        <div class="ts-sccb-logo">
                            <span class="dashicons dashicons-shield-alt"></span>
                        </div>
                        <div class="ts-sccb-header-text">
                            <h1>TS Admin Control Hub</h1>
                            <p>Database Cleanup & Security Suite</p>
                        </div>
                    </div>
                    <div class="ts-sccb-badge">
                        <span class="ts-sccb-badge-dot"></span> System Guard Active
                    </div>
                </header>

                <!-- Stats & Settings Grid -->
                <div class="ts-sccb-grid">
                    <!-- Status Card 1: Blog Posts -->
                    <div class="ts-sccb-card" id="ts-sccb-posts-card">
                        <div class="ts-sccb-card-header">
                            <div class="ts-sccb-card-icon post-icon">
                                <span class="dashicons dashicons-admin-post"></span>
                            </div>
                            <h3>Blog Posts in Database</h3>
                        </div>
                        <div class="ts-sccb-stat-wrapper">
                            <div class="ts-sccb-stat" id="ts-sccb-post-count"><?php echo esc_html($total_posts); ?></div>
                            <p>Total posts of type <code>post</code> (including published, drafts, and trash).</p>
                        </div>
                    </div>

                    <!-- Status Card 2: Comments Block -->
                    <div class="ts-sccb-card <?php echo $comments_blocked ? 'active-glow' : 'inactive-glow'; ?>" id="ts-sccb-status-card">
                        <div class="ts-sccb-card-header">
                            <div class="ts-sccb-card-icon status-icon">
                                <span class="dashicons <?php echo $comments_blocked ? 'dashicons-no' : 'dashicons-admin-comments'; ?>"></span>
                            </div>
                            <h3>Comment Blocking Status</h3>
                        </div>
                        <div class="ts-sccb-stat-wrapper">
                            <div class="ts-sccb-status-row">
                                <span class="ts-sccb-status-text" id="ts-sccb-status-label">
                                    <?php echo $comments_blocked ? 'Comments Blocked' : 'Comments Allowed'; ?>
                                </span>
                                <label class="ts-sccb-switch">
                                    <input type="checkbox" id="ts-sccb-toggle-comments" <?php checked($comments_blocked); ?>>
                                    <span class="ts-sccb-slider"></span>
                                </label>
                            </div>
                            <p id="ts-sccb-status-desc">
                                <?php echo $comments_blocked ? 'All comment forms are globally hidden and frontend submissions are rejected.' : 'WordPress comments are allowed on posts based on default settings.'; ?>
                            </p>
                        </div>
                    </div>

                    <!-- Status Card 3: XML-RPC Shield -->
                    <div class="ts-sccb-card <?php echo $xmlrpc_blocked ? 'active-glow' : 'inactive-glow'; ?>" id="ts-sccb-xmlrpc-card">
                        <div class="ts-sccb-card-header">
                            <div class="ts-sccb-card-icon status-icon">
                                <span class="dashicons <?php echo $xmlrpc_blocked ? 'dashicons-lock' : 'dashicons-unlock'; ?>"></span>
                            </div>
                            <h3>XML-RPC Security Shield</h3>
                        </div>
                        <div class="ts-sccb-stat-wrapper">
                            <div class="ts-sccb-status-row">
                                <span class="ts-sccb-status-text" id="ts-sccb-xmlrpc-label">
                                    <?php echo $xmlrpc_blocked ? 'XML-RPC Disabled' : 'XML-RPC Enabled'; ?>
                                </span>
                                <label class="ts-sccb-switch">
                                    <input type="checkbox" id="ts-sccb-toggle-xmlrpc" <?php checked($xmlrpc_blocked); ?>>
                                    <span class="ts-sccb-slider"></span>
                                </label>
                            </div>
                            <p id="ts-sccb-xmlrpc-desc">
                                <?php echo $xmlrpc_blocked ? 'XML-RPC endpoint is completely disabled. Remote publishing bots cannot post.' : 'XML-RPC is enabled. Remote apps and publishing bots can access the site.'; ?>
                            </p>
                        </div>
                    </div>

                    <!-- Status Card 4: Anti-Spam Post Shield -->
                    <div class="ts-sccb-card <?php echo $posts_blocked ? 'active-glow' : 'inactive-glow'; ?>" id="ts-sccb-posts-block-card">
                        <div class="ts-sccb-card-header">
                            <div class="ts-sccb-card-icon status-icon">
                                <span class="dashicons <?php echo $posts_blocked ? 'dashicons-shield' : 'dashicons-welcome-write-blog'; ?>"></span>
                            </div>
                            <h3>Anti-Spam Post Shield</h3>
                        </div>
                        <div class="ts-sccb-stat-wrapper">
                            <div class="ts-sccb-status-row">
                                <span class="ts-sccb-status-text" id="ts-sccb-posts-block-label">
                                    <?php echo $posts_blocked ? 'Post Shield Active' : 'Post Shield Disabled'; ?>
                                </span>
                                <label class="ts-sccb-switch">
                                    <input type="checkbox" id="ts-sccb-toggle-posts-block" <?php checked($posts_blocked); ?>>
                                    <span class="ts-sccb-slider"></span>
                                </label>
                            </div>
                            <p id="ts-sccb-posts-block-desc">
                                <?php echo $posts_blocked ? 'New blog posts (type: post) are auto-trashed on creation. (Disable this to post legitimately).' : 'Blog post creation is allowed normally. Ensure security checks are in place.'; ?>
                            </p>
                        </div>
                    </div>

                    <!-- Status Card 5: Custom Login URL Shield (Spans full width) -->
                    <div class="ts-sccb-card ts-sccb-card-full <?php echo $has_slug ? 'active-glow' : 'inactive-glow'; ?>" id="ts-sccb-login-url-card">
                        <div class="ts-sccb-card-header">
                            <div class="ts-sccb-card-icon status-icon">
                                <span class="dashicons <?php echo $has_slug ? 'dashicons-admin-links' : 'dashicons-admin-generic'; ?>"></span>
                            </div>
                            <h3>Custom Login URL Shield</h3>
                        </div>
                        <div class="ts-sccb-stat-wrapper">
                            <div class="ts-sccb-login-slug-row">
                                <input type="text" id="ts-sccb-login-slug" class="ts-sccb-input" value="<?php echo esc_attr($saved_slug); ?>" placeholder="e.g. secret-login-page">
                                <button type="button" class="ts-sccb-btn-primary" id="ts-sccb-save-slug-btn">Save Login Slug</button>
                            </div>
                            <p id="ts-sccb-login-slug-desc">
                                <?php 
                                if ($has_slug) {
                                    echo 'Active custom login page: <a href="' . esc_url(site_url($saved_slug)) . '" target="_blank" class="ts-sccb-link">' . esc_html(site_url($saved_slug)) . '</a>';
                                } else {
                                    echo 'Default login URL active (/wp-login.php). Enter a custom slug to hide it.';
                                }
                                ?>
                            </p>
                        </div>
                    </div>
                </div>

                <!-- Action Section -->
                <div class="ts-sccb-action-box">
                    <div class="ts-sccb-action-header">
                        <div class="ts-sccb-action-alert-icon">
                            <span class="dashicons dashicons-warning"></span>
                        </div>
                        <div>
                            <h2>Clean Database Blog Posts</h2>
                            <p>Permanently delete all <strong>blog posts (post type: 'post')</strong>, including comments, revisions, and metadata. This action will NOT affect pages, courses, lessons, topics, or products.</p>
                        </div>
                    </div>
                    
                    <div class="ts-sccb-button-wrapper">
                        <button type="button" class="ts-sccb-btn-danger" id="ts-sccb-clean-btn" <?php echo ($total_posts === 0) ? 'disabled' : ''; ?>>
                            <span class="dashicons dashicons-trash"></span> Clean Spam Blog Posts
                        </button>
                    </div>

                    <!-- Progress Bar Container -->
                    <div class="ts-sccb-progress-container" style="display: none;">
                        <div class="ts-sccb-progress-header">
                            <span class="ts-sccb-progress-text" id="ts-sccb-progress-status">Initializing database scrub...</span>
                            <span class="ts-sccb-progress-pct" id="ts-sccb-progress-pct-val">0%</span>
                        </div>
                        <div class="ts-sccb-progress-bar-wrapper">
                            <div class="ts-sccb-progress-bar" id="ts-sccb-progress-fill" style="width: 0%;"></div>
                        </div>
                    </div>

                    <!-- Result Message -->
                    <div class="ts-sccb-message" id="ts-sccb-result-message" style="display: none;"></div>
                </div>
                
                <footer class="ts-sccb-footer">
                    <p>&copy; <?php echo date('Y'); ?> Techsoul &bull; Premium Security Administration</p>
                </footer>
            </div>
        </div>
        <?php
    }
}


// ==========================================
// 5. SECURE AJAX ACTION FOR CLEANING POSTS
// ==========================================
add_action('wp_ajax_ts_sccb_clean_posts', 'ts_sccb_clean_posts_callback');
if (!function_exists('ts_sccb_clean_posts_callback')) {
    function ts_sccb_clean_posts_callback() {
        check_ajax_referer('ts_sccb_nonce', 'security');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized access.'));
        }

        global $wpdb;

        // Fetch all posts of type 'post'
        $post_ids = $wpdb->get_col("SELECT ID FROM {$wpdb->posts} WHERE post_type = 'post'");

        if (empty($post_ids)) {
            wp_send_json_success(array(
                'message' => 'No blog posts found to clean.',
                'count'   => 0
            ));
        }

        $total_posts = count($post_ids);
        $post_ids_placeholder = implode(',', array_map('intval', $post_ids));

        $revision_ids = $wpdb->get_col("SELECT ID FROM {$wpdb->posts} WHERE post_type = 'revision' AND post_parent IN ($post_ids_placeholder)");
        $all_ids = array_merge($post_ids, $revision_ids);
        $all_ids_placeholder = implode(',', array_map('intval', $all_ids));

        $term_taxonomy_ids = $wpdb->get_col("SELECT DISTINCT term_taxonomy_id FROM {$wpdb->term_relationships} WHERE object_id IN ($post_ids_placeholder)");
        $comment_ids = $wpdb->get_col("SELECT comment_ID FROM {$wpdb->comments} WHERE comment_post_ID IN ($post_ids_placeholder)");

        $wpdb->query("START TRANSACTION");

        try {
            if (!empty($post_ids)) {
                $wpdb->query("DELETE FROM {$wpdb->term_relationships} WHERE object_id IN ($post_ids_placeholder)");
            }

            if (!empty($all_ids)) {
                $wpdb->query("DELETE FROM {$wpdb->postmeta} WHERE post_id IN ($all_ids_placeholder)");
            }

            if (!empty($comment_ids)) {
                $comment_ids_placeholder = implode(',', array_map('intval', $comment_ids));
                $wpdb->query("DELETE FROM {$wpdb->commentmeta} WHERE comment_id IN ($comment_ids_placeholder)");
                $wpdb->query("DELETE FROM {$wpdb->comments} WHERE comment_ID IN ($comment_ids_placeholder)");
            }

            if (!empty($all_ids)) {
                $wpdb->query("DELETE FROM {$wpdb->posts} WHERE ID IN ($all_ids_placeholder)");
            }

            $wpdb->query("COMMIT");

            if (!empty($term_taxonomy_ids)) {
                wp_update_term_count_now($term_taxonomy_ids, 'category');
                wp_update_term_count_now($term_taxonomy_ids, 'post_tag');
            }

            wp_send_json_success(array(
                'message' => sprintf('Deleted %d spam posts, %d revisions, and associated metadata.', $total_posts, count($revision_ids)),
                'count'   => 0
            ));

        } catch (Exception $e) {
            $wpdb->query("ROLLBACK");
            wp_send_json_error(array(
                'message' => 'Database error during deletion: ' . $e->getMessage()
            ));
        }
    }
}


// ==========================================
// 6. SECURE AJAX ACTIONS FOR SETTINGS & SLUG
// ==========================================

// General settings toggle AJAX
add_action('wp_ajax_ts_sccb_toggle_settings', 'ts_sccb_toggle_settings_callback');
if (!function_exists('ts_sccb_toggle_settings_callback')) {
    function ts_sccb_toggle_settings_callback() {
        check_ajax_referer('ts_sccb_nonce', 'security');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized access.'));
        }

        $setting = isset($_POST['setting']) ? sanitize_text_field($_POST['setting']) : '';
        $state = isset($_POST['state']) && $_POST['state'] === 'true' ? 'yes' : 'no';
        
        $allowed_settings = array(
            'ts_sccb_block_comments' => 'Comment blocker setting',
            'ts_sccb_block_xmlrpc'   => 'XML-RPC shield setting',
            'ts_sccb_block_posts'    => 'Anti-spam post shield setting'
        );

        if (!array_key_exists($setting, $allowed_settings)) {
            wp_send_json_error(array('message' => 'Invalid setting name.'));
        }

        update_option($setting, $state);
        
        wp_send_json_success(array(
            'setting' => $setting,
            'state' => $state,
            'message' => 'Setting updated successfully.'
        ));
    }
}

// Custom login URL save AJAX
add_action('wp_ajax_ts_sccb_save_login_slug', 'ts_sccb_save_login_slug_callback');
if (!function_exists('ts_sccb_save_login_slug_callback')) {
    function ts_sccb_save_login_slug_callback() {
        check_ajax_referer('ts_sccb_nonce', 'security');
        
        if (!current_user_can('manage_options')) {
            wp_send_json_error(array('message' => 'Unauthorized access.'));
        }

        $slug = isset($_POST['slug']) ? sanitize_title($_POST['slug']) : '';
        
        // Check conflicts with reserved WordPress endpoints
        $reserved = array('wp-admin', 'wp-login', 'wp-login.php', 'login', 'admin', 'xmlrpc.php', 'wp-json', 'index.php');
        if (!empty($slug) && in_array($slug, $reserved)) {
            wp_send_json_error(array('message' => 'This slug is reserved by WordPress. Please choose another.'));
        }

        update_option('ts_sccb_login_slug', $slug);
        
        $site_url = site_url($slug);
        wp_send_json_success(array(
            'slug' => $slug,
            'full_url' => $site_url,
            'message' => empty($slug) ? 'Login URL reverted to default.' : 'Custom login URL set successfully.'
        ));
    }
}
