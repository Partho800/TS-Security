jQuery(document).ready(function ($) {
    var $cleanBtn = $('#ts-sccb-clean-btn');
    var $progressContainer = $('.ts-sccb-progress-container');
    var $progressBar = $('#ts-sccb-progress-fill');
    var $progressStatus = $('#ts-sccb-progress-status');
    var $progressPctVal = $('#ts-sccb-progress-pct-val');
    var $resultMsg = $('#ts-sccb-result-message');
    var $postCountStat = $('#ts-sccb-post-count');

    // Helper: Show Toast Notification
    function showToast(message, type) {
        var isSuccess = type === 'success';
        var icon = isSuccess ? 'dashicons-yes-alt' : 'dashicons-warning';
        var toastClass = isSuccess ? 'toast-success' : 'toast-error';
        
        var $toast = $('<div class="ts-sccb-toast ' + toastClass + '">' +
            '<span class="dashicons ' + icon + '"></span>' +
            '<span>' + message + '</span>' +
            '</div>');
            
        $('#ts-sccb-toast-container').append($toast);
        
        // Auto-dismiss after 3.5 seconds
        setTimeout(function() {
            $toast.css({
                'transform': 'translateX(120%)',
                'transition': 'transform 0.4s ease, opacity 0.4s ease',
                'opacity': '0'
            });
            setTimeout(function() {
                $toast.remove();
            }, 400);
        }, 3500);
    }

    // ==========================================
    // 1. AJAX: POSTS CLEANUP ACTION
    // ==========================================
    $cleanBtn.on('click', function (e) {
        e.preventDefault();

        if (!confirm('Are you absolutely sure you want to permanently delete all blog posts? This action cannot be undone!')) {
            return;
        }

        $cleanBtn.prop('disabled', true);
        $resultMsg.hide().removeClass('success error').html('');
        
        $progressContainer.fadeIn(250);
        $progressBar.css('width', '15%');
        $progressPctVal.text('15%');
        $progressStatus.text('Analyzing database schemas...');

        setTimeout(function() {
            $progressBar.css('width', '45%');
            $progressPctVal.text('45%');
            $progressStatus.text('Clearing post records, term relationships, and comments...');
        }, 600);

        setTimeout(function() {
            $progressBar.css('width', '75%');
            $progressPctVal.text('75%');
            $progressStatus.text('Optimizing database table counts...');
        }, 1200);

        $.ajax({
            url: ts_sccb_ajax.ajax_url,
            type: 'POST',
            dataType: 'json',
            data: {
                action: 'ts_sccb_clean_posts',
                security: ts_sccb_ajax.nonce
            },
            success: function (response) {
                if (response.success) {
                    $progressBar.css('width', '100%');
                    $progressPctVal.text('100%');
                    $progressStatus.text('Database cleanup complete!');
                    
                    setTimeout(function() {
                        $progressContainer.fadeOut(250, function() {
                            $postCountStat.text('0');
                            $resultMsg.addClass('success')
                                .html('<span class="dashicons dashicons-yes"></span> ' + response.data.message)
                                .fadeIn(300);
                            
                            $cleanBtn.prop('disabled', true);
                            showToast('Blog clean up succeeded!', 'success');
                        });
                    }, 600);
                } else {
                    handleCleanError(response.data.message || 'An error occurred.');
                }
            },
            error: function () {
                handleCleanError('Network request failed. Please check server status.');
            }
        });
    });

    function handleCleanError(errorMsg) {
        $progressBar.css('width', '0%');
        $progressPctVal.text('0%');
        $progressContainer.hide();
        $cleanBtn.prop('disabled', false);
        
        $resultMsg.addClass('error')
            .html('<span class="dashicons dashicons-warning"></span> ' + errorMsg)
            .fadeIn(300);
            
        showToast(errorMsg, 'error');
    }

    // ==========================================
    // 2. AJAX: SECURITY SETTINGS TOGGLES
    // ==========================================
    function handleToggle(selector, optionName, successMsgActive, successMsgInactive, activeLabel, inactiveLabel, activeDesc, inactiveDesc, activeIconClass, inactiveIconClass) {
        $(selector).on('change', function () {
            var $this = $(this);
            var isChecked = $this.is(':checked');
            var $card = $this.closest('.ts-sccb-card');
            var $label = $card.find('.ts-sccb-status-text');
            var $desc = $card.find('p');
            var $icon = $card.find('.status-icon span');
            
            $this.prop('disabled', true);
            
            $.ajax({
                url: ts_sccb_ajax.ajax_url,
                type: 'POST',
                dataType: 'json',
                data: {
                    action: 'ts_sccb_toggle_settings',
                    setting: optionName,
                    state: isChecked,
                    security: ts_sccb_ajax.nonce
                },
                success: function (response) {
                    $this.prop('disabled', false);
                    if (response.success) {
                        if (isChecked) {
                            $card.removeClass('inactive-glow').addClass('active-glow');
                            $label.text(activeLabel);
                            $desc.text(activeDesc);
                            $icon.attr('class', 'dashicons ' + activeIconClass);
                            showToast(successMsgActive, 'success');
                        } else {
                            $card.removeClass('active-glow').addClass('inactive-glow');
                            $label.text(inactiveLabel);
                            $desc.text(inactiveDesc);
                            $icon.attr('class', 'dashicons ' + inactiveIconClass);
                            showToast(successMsgInactive, 'success');
                        }
                    } else {
                        $this.prop('checked', !isChecked);
                        showToast('Failed to save settings.', 'error');
                    }
                },
                error: function () {
                    $this.prop('disabled', false);
                    $this.prop('checked', !isChecked);
                    showToast('Server connection error.', 'error');
                }
            });
        });
    }

    // Bind Comments Blocker
    handleToggle(
        '#ts-sccb-toggle-comments',
        'ts_sccb_block_comments',
        'Comment blocker activated globally!',
        'Comment blocker deactivated.',
        'Comments Blocked',
        'Comments Allowed',
        'All comment forms are globally hidden and frontend submissions are rejected.',
        'WordPress comments are allowed on posts based on default settings.',
        'dashicons-no',
        'dashicons-admin-comments'
    );

    // Bind XML-RPC Shield
    handleToggle(
        '#ts-sccb-toggle-xmlrpc',
        'ts_sccb_block_xmlrpc',
        'XML-RPC Protection enabled!',
        'XML-RPC Protection disabled.',
        'XML-RPC Disabled',
        'XML-RPC Enabled',
        'XML-RPC endpoint is completely disabled. Remote publishing bots cannot post.',
        'XML-RPC is enabled. Remote apps and publishing bots can access the site.',
        'dashicons-lock',
        'dashicons-unlock'
    );

    // Bind Anti-Spam Post Shield
    handleToggle(
        '#ts-sccb-toggle-posts-block',
        'ts_sccb_block_posts',
        'Anti-Spam Post Shield activated!',
        'Anti-Spam Post Shield deactivated.',
        'Post Shield Active',
        'Post Shield Disabled',
        'New blog posts (type: post) are auto-trashed on creation. (Disable this to post legitimately).',
        'Blog post creation is allowed normally. Ensure security checks are in place.',
        'dashicons-shield',
        'dashicons-welcome-write-blog'
    );

    // ==========================================
    // 3. AJAX: SAVE CUSTOM LOGIN URL SLUG
    // ==========================================
    $('#ts-sccb-save-slug-btn').on('click', function (e) {
        e.preventDefault();
        
        var $btn = $(this);
        var $input = $('#ts-sccb-login-slug');
        var slugVal = $input.val().trim();
        var $card = $('#ts-sccb-login-url-card');
        var $desc = $('#ts-sccb-login-slug-desc');
        var $icon = $card.find('.status-icon span');
        
        $btn.prop('disabled', true);
        $input.prop('disabled', true);
        
        $.ajax({
            url: ts_sccb_ajax.ajax_url,
            type: 'POST',
            dataType: 'json',
            data: {
                action: 'ts_sccb_save_login_slug',
                slug: slugVal,
                security: ts_sccb_ajax.nonce
            },
            success: function (response) {
                $btn.prop('disabled', false);
                $input.prop('disabled', false);
                
                if (response.success) {
                    var newSlug = response.data.slug;
                    var fullUrl = response.data.full_url;
                    
                    if (newSlug !== '') {
                        $card.removeClass('inactive-glow').addClass('active-glow');
                        $icon.removeClass('dashicons-admin-generic').addClass('dashicons-admin-links');
                        $desc.html('Active custom login page: <a href="' + fullUrl + '" target="_blank" class="ts-sccb-link">' + fullUrl + '</a>');
                        showToast('Custom login URL updated!', 'success');
                    } else {
                        $card.removeClass('active-glow').addClass('inactive-glow');
                        $icon.removeClass('dashicons-admin-links').addClass('dashicons-admin-generic');
                        $desc.text('Default login URL active (/wp-login.php). Enter a custom slug to hide it.');
                        showToast('Custom login URL disabled. Reverted to default.', 'success');
                    }
                } else {
                    showToast(response.data.message || 'Error saving slug.', 'error');
                }
            },
            error: function () {
                $btn.prop('disabled', false);
                $input.prop('disabled', false);
                showToast('Server connection error.', 'error');
            }
        });
    });
});
