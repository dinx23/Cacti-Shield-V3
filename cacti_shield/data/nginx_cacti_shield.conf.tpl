# Cacti Shield - hardened nginx front for Cacti.
# Rendered by: cacti-shield render-nginx. Review before use; test with `nginx -t`.
# Assumes Cacti is served at the root of the upstream (adjust locations if it lives under /cacti/).
#
# Put the first four directives in the http {} context (or a conf.d file), then the server block.

limit_req_zone $binary_remote_addr zone=cacti_shield_general:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=cacti_shield_sensitive:10m rate=1r/s;

# 1 when the request carries a Cacti session cookie. Logged so `cacti-shield scan-logs` can use it.
map $cookie_Cacti $cacti_has_session {
    default 1;
    ""      0;
}

log_format cacti_shield '$remote_addr - $remote_user [$time_local] "$request" '
                        '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                        'has_session=$cacti_has_session';

server {
    listen 80;
    server_name {{SERVER_NAME}};
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name {{SERVER_NAME}};

    ssl_certificate     {{TLS_CERT}};
    ssl_certificate_key {{TLS_KEY}};
    ssl_protocols       TLSv1.2 TLSv1.3;

    access_log /var/log/nginx/cacti_shield_access.log cacti_shield;
    error_log  /var/log/nginx/cacti_shield_error.log warn;

    server_tokens off;
    client_max_body_size 1m;
    client_body_timeout 10s;

    # --- Layer 1: network allow-list (only these networks may reach the UI) ---
{{ALLOW_BLOCK}}
    deny all;

    # --- Layer 2: response hardening ---
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header Referrer-Policy "same-origin" always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    proxy_hide_header X-Powered-By;

    # --- Layer 3: never expose operational directories ---
    location ~* ^/(install|cli|log|rra|scripts)(/|$) {
        return 404;
    }

    # --- Layer 4: profile/settings endpoints ---
    # The 4HTTP2SHELL chain writes a poisoned value through a profile setting.
    #  - require a session cookie (guests without one never reach PHP)
    #  - numeric parameters must be digits only
    #  - slow down repeated writes
    # This does NOT replace disabling guest access: a guest who visited first has a cookie.
    location ~* ^/(auth_profile|graph_settings)\.php$ {
        if ($cacti_has_session = 0)                { return 403; }
        if ($arg_rows !~ "^[0-9]*$")               { return 400; }
        if ($arg_num_rows !~ "^[0-9]*$")           { return 400; }
        if ($arg_graphs_per_page !~ "^[0-9]*$")    { return 400; }
        if ($arg_treeview_graphs_per_page !~ "^[0-9]*$") { return 400; }
        limit_req zone=cacti_shield_sensitive burst=5 nodelay;
        proxy_pass http://{{UPSTREAM}};
        include /etc/nginx/proxy_params;
    }

    # --- Layer 5: realtime poller endpoints are chain targets; throttle them ---
    location ~* ^/(graph_realtime|poller_realtime)\.php$ {
        if ($cacti_has_session = 0) { return 403; }
        limit_req zone=cacti_shield_sensitive burst=10 nodelay;
        proxy_pass http://{{UPSTREAM}};
        include /etc/nginx/proxy_params;
    }

    location / {
        limit_req zone=cacti_shield_general burst=30 nodelay;
        proxy_pass http://{{UPSTREAM}};
        include /etc/nginx/proxy_params;
    }
}
