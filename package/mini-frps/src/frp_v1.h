/* frp_v1.h — frp wire protocol v1 兼容层 (TLS + yamux 多路复用 + v1 JSON 消息)
 *
 * 让 Lucky 内置 frpc / 官方 frpc 0.70 的默认配置
 *   wireProtocol = "v1", tcpMux = true, tls.enable = true
 * 能连接 mini-frps 并转发 tcp 代理。
 *
 * 由 mini-frps.c 在文件后部 #include，直接复用其中的 static 变量与函数
 * （logmsg / token / json_* / peer_str / proxies[] / alloc_proxy / create_proxy_listener ...）。
 *
 * 协议要点（均已对照 frp 0.70 源码 + fatedier/yamux fork 核实）：
 *  - 传输层：可选 TLS（frpc 默认直连 TLS，客户端无 CA 时 InsecureSkipVerify）
 *  - 之上为 yamux：12 字节头 version(0)/type/flags/streamID/len(BE)，DATA 帧后跟 len 字节负载；
 *           StreamID 客户端用奇数；SYN 建流、ACK 确认、WINDOW 增减发送窗口、FIN/RST 关闭；
 *           PING(SYN) 需回 PING(ACK)；初始窗口 256KB（frpc 会在 SYN 的 WINDOW 帧里把窗口抬到 6MB）
 *  - 每条 yamux 流承载一路 frp v1 会话：首字节 'o' = Login（控制流），'w' = NewWorkConn（工作流）
 *  - v1 消息：1 字节 ASCII 类型 + 8 字节大端长度 + JSON
 *  - 控制流：Login/LoginResp 走明文，之后客户端用传统 AES-128-CFB（key = PBKDF2-HMAC-SHA1(token,"frp",64,16)，
 *            首 16 字节为 IV）封装双向数据；工作流始终明文（不支持 use_encryption/compression）
 */
 
/* ---------------- 字节序 ---------------- */
static uint32_t ym_be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void ym_put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}
static void ym_put64(unsigned char *p, uint64_t v) {
    int i;
    for (i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * (7 - i)));
}
static uint64_t ym_get64(const unsigned char *p) {
    uint64_t v = 0; int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* ---------------- 流缓冲 ---------------- */
static int ym_rx_add(YMStream *st, const unsigned char *d, int n) {
    if (n <= 0) return 0;
    if (st->rxoff == st->rxlen) st->rxoff = st->rxlen = 0;
    else if (st->rxoff > 0 && st->rxcap - st->rxlen < n) {
        memmove(st->rx, st->rx + st->rxoff, (size_t)(st->rxlen - st->rxoff));
        st->rxlen -= st->rxoff;
        st->rxoff = 0;
    }
    if (st->rxlen + n > st->rxcap) {
        int nc = st->rxcap ? st->rxcap : 4096;
        unsigned char *np;
        while (nc < st->rxlen + n) nc *= 2;
        if (nc > YM_RX_MAX) nc = YM_RX_MAX;
        if (st->rxlen + n > nc) return -1;
        np = (unsigned char *)realloc(st->rx, (size_t)nc);
        if (!np) return -1;
        st->rx = np;
        st->rxcap = nc;
    }
    memcpy(st->rx + st->rxlen, d, (size_t)n);
    st->rxlen += n;
    return 0;
}

static int ym_tx_add(YMStream *st, const unsigned char *d, int n) {
    if (n <= 0) return 0;
    if (st->txoff == st->txlen) st->txoff = st->txlen = 0;
    else if (st->txoff > 0 && st->txcap - st->txlen < n) {
        memmove(st->tx, st->tx + st->txoff, (size_t)(st->txlen - st->txoff));
        st->txlen -= st->txoff;
        st->txoff = 0;
    }
    if (st->txlen + n > st->txcap) {
        int nc = st->txcap ? st->txcap : 4096;
        unsigned char *np;
        while (nc < st->txlen + n) nc *= 2;
        if (nc > YM_TX_MAX) nc = YM_TX_MAX;
        if (st->txlen + n > nc) return -1;
        np = (unsigned char *)realloc(st->tx, (size_t)nc);
        if (!np) return -1;
        st->tx = np;
        st->txcap = nc;
    }
    memcpy(st->tx + st->txlen, d, (size_t)n);
    st->txlen += n;
    return 0;
}

/* 保证发送缓冲容量（工作流建好后先预留，避免因 txcap<16384 而永远不读外部套接字） */
static void ym_tx_ensure(YMStream *st, int want) {
    int nc;
    unsigned char *np;
    if (st->txcap >= want) return;
    nc = st->txcap ? st->txcap : 4096;
    while (nc < want) nc *= 2;
    if (nc > YM_TX_MAX) nc = YM_TX_MAX;
    if (nc <= st->txcap) return;
    np = (unsigned char *)realloc(st->tx, (size_t)nc);
    if (np) { st->tx = np; st->txcap = nc; }
}

/* ---------------- 底层读写的 TLS 适配 ---------------- */
#ifdef USE_MBEDTLS
static mbedtls_ssl_config g_ssl_conf;
static mbedtls_ctr_drbg_context g_drbg;
static mbedtls_entropy_context g_entropy;
static mbedtls_x509_crt g_cert;
static mbedtls_pk_context g_key;
static int g_tls_ok;

static int ym_tls_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    YMSession *s = (YMSession *)ctx;
    ssize_t r;
    do { r = send(s->fd, (const char *)buf, len, MSG_NOSIGNAL); } while (r < 0 && SOCK_EINTR());
    if (r <= 0) return MBEDTLS_ERR_NET_SEND_FAILED;
    return (int)r;
}
static int ym_tls_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    YMSession *s = (YMSession *)ctx;
    ssize_t r;
    /* 建连时已预读的字节（首字节 0x16）要先还给 TLS */
    if (s->preoff < s->prelen) {
        int take = s->prelen - s->preoff;
        if ((size_t)take > len) take = (int)len;
        memcpy(buf, s->pre + s->preoff, (size_t)take);
        s->preoff += take;
        return take;
    }
    do { r = recv(s->fd, (char *)buf, len, 0); } while (r < 0 && SOCK_EINTR());
    if (r == 0) return 0; /* 对端关闭 */
    if (r < 0) return MBEDTLS_ERR_NET_RECV_FAILED;
    return (int)r;
}
#endif

static int ym_raw_write(YMSession *s, const void *vp, int n) {
#ifdef USE_MBEDTLS
    if (s->tls) {
        const unsigned char *p = (const unsigned char *)vp;
        while (n > 0) {
            int r = mbedtls_ssl_write(&s->ssl, p, (size_t)n);
            if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (r <= 0) return -1;
            p += r; n -= r;
        }
        return 0;
    }
#endif
    return write_all(s->fd, vp, n);
}

static int ym_raw_read(YMSession *s, void *vp, int n) {
    unsigned char *out = (unsigned char *)vp;
    int got = 0;
    while (got < n) {
        if (s->preoff < s->prelen) {
            out[got++] = s->pre[s->preoff++];
            continue;
        }
#ifdef USE_MBEDTLS
        if (s->tls) {
            int r = mbedtls_ssl_read(&s->ssl, out + got, (size_t)(n - got));
            if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            if (r <= 0) return -1;
            got += r;
            continue;
        }
#endif
        {
            ssize_t r = recv(s->fd, out + got, (size_t)(n - got), 0);
            if (r < 0) { if (SOCK_EINTR()) continue; return -1; }
            if (r == 0) return -1;
            got += (int)r;
        }
    }
    return 0;
}

static int ym_data_avail(YMSession *s) {
    if (s->preoff < s->prelen) return 1;
#ifdef USE_MBEDTLS
    if (s->tls && mbedtls_ssl_get_bytes_avail(&s->ssl) > 0) return 1;
#endif
    {
        fd_set rf; struct timeval tv; int r;
        FD_ZERO(&rf);
        FD_SET(s->fd, &rf);
        tv.tv_sec = 0; tv.tv_usec = 0;
        r = select(s->fd + 1, &rf, NULL, NULL, &tv);
        return (r > 0 && FD_ISSET(s->fd, &rf));
    }
}

/* ---------------- yamux 帧发送 ---------------- */
static int ym_send_hdr(YMSession *s, int type, int flags, uint32_t sid, uint32_t len) {
    unsigned char h[12];
    h[0] = 0;
    h[1] = (unsigned char)type;
    h[2] = (unsigned char)((unsigned)flags >> 8);
    h[3] = (unsigned char)flags;
    ym_put32(h + 4, sid);
    ym_put32(h + 8, len);
    return ym_raw_write(s, h, 12);
}
static int ym_send_win(YMSession *s, YMStream *st, int flags, uint32_t delta) {
    return ym_send_hdr(s, YM_WINDOW, flags, st->id, delta);
}

static int ym_flush_tx(YMSession *s, YMStream *st) {
    while (st->txlen > st->txoff && st->send_win > 0) {
        int avail = st->txlen - st->txoff, n = avail;
        if (n > 16384) n = 16384;
        if ((long long)n > st->send_win) n = (int)st->send_win;
        if (ym_send_hdr(s, YM_DATA, 0, st->id, (uint32_t)n) < 0) return -1;
        if (ym_raw_write(s, st->tx + st->txoff, n) < 0) return -1;
        st->txoff += n;
        st->send_win -= n;
    }
    if (st->txoff == st->txlen) st->txoff = st->txlen = 0;
    else if (st->txoff > 0 && st->txcap - st->txlen < 16384) {
        memmove(st->tx, st->tx + st->txoff, (size_t)(st->txlen - st->txoff));
        st->txlen -= st->txoff;
        st->txoff = 0;
    }
    return 0;
}

/* ---------------- 流管理 ---------------- */
static YMStream *ym_find_stream(YMSession *s, uint32_t id) {
    int i;
    for (i = 0; i < YM_MAX_STREAMS; i++)
        if (s->st[i].used && s->st[i].id == id) return &s->st[i];
    return NULL;
}
static YMStream *ym_new_stream(YMSession *s, uint32_t id) {
    int i;
    for (i = 0; i < YM_MAX_STREAMS; i++) {
        YMStream *st = &s->st[i];
        if (st->used) continue;
        memset(st, 0, sizeof(*st));
        st->used = 1;
        st->id = id;
        st->ext_fd = -1;
        st->send_win = YM_INIT_WIN;
        st->start = time(NULL);
        return st;
    }
    return NULL;
}
static void ym_free_stream(YMSession *s, YMStream *st) {
    (void)s;
    if (!st->used) return;
    if (st->ext_fd >= 0) close(st->ext_fd);
    free(st->rx);
    free(st->tx);
    memset(st, 0, sizeof(*st));
    st->ext_fd = -1;
}

static void ym_close_session(YMSession *s, const char *why);
static void ym_service_stream(YMSession *s, YMStream *st);

/* ---------------- v1 消息编码 ---------------- */
static int v1_send_msg(YMSession *s, YMStream *st, int type, const char *json) {
    int jl = (int)strlen(json);
    unsigned char *buf = (unsigned char *)malloc((size_t)(9 + jl));
    int rc;
    if (!buf) return -1;
    buf[0] = (unsigned char)type;
    ym_put64(buf + 1, (uint64_t)jl);
    memcpy(buf + 9, json, (size_t)jl);
    if (st->role == 1 && st->c_on) {
        if (!st->c_wr_ok) {
            unsigned char iv[16];
            get_random(iv, 16);
            if (ym_tx_add(st, iv, 16) < 0) { free(buf); return -1; }
            cfb128_init(&st->c_wr, s->v1_key, iv);
            st->c_wr_ok = 1;
        }
        cfb128_encrypt(&st->c_wr, buf, 9 + jl);
    }
    rc = ym_tx_add(st, buf, 9 + jl);
    free(buf);
    return rc;
}

/* 控制流收到的一段数据：登录后需先取 16 字节 IV，然后 AES-128-CFB 解密 */
static int ym_stream_rx_data(YMSession *s, YMStream *st, const unsigned char *d, int n) {
    if (n <= 0) return 0;
    if (st->role == 2) {
        st->bytes_out += (unsigned long long)n;
        g_bytes_out += (unsigned long long)n;
    }
    if (st->role == 1 && st->c_on) {
        int i = 0;
        unsigned char tmp[2048];
        while (i < n) {
            if (!st->c_rd_ok) {
                int take = 16 - st->ivlen;
                if (take > n - i) take = n - i;
                memcpy(st->ivbuf + st->ivlen, d + i, (size_t)take);
                st->ivlen += take;
                i += take;
                if (st->ivlen < 16) break;
                cfb128_init(&st->c_rd, s->v1_key, st->ivbuf);
                st->c_rd_ok = 1;
                continue;
            }
            {
                int chunk = n - i;
                if (chunk > (int)sizeof(tmp)) chunk = (int)sizeof(tmp);
                memcpy(tmp, d + i, (size_t)chunk);
                cfb128_decrypt(&st->c_rd, tmp, chunk);
                if (ym_rx_add(st, tmp, chunk) < 0) return -1;
                i += chunk;
            }
        }
        return 0;
    }
    return ym_rx_add(st, d, n);
}

/* ---------------- v1 控制消息处理 ---------------- */
static void ym_handle_newproxy(YMSession *s, YMStream *st, const char *body) {
    char name[96] = "", ptype[32] = "", esc[256], resp[512];
    long long port_ll = 0;
    int port, i, fd;
    Proxy *px;

    json_str(body, "proxy_name", name, sizeof(name));
    json_str(body, "proxy_type", ptype, sizeof(ptype));
    if (!name[0] || !json_ll(body, "remote_port", &port_ll) || port_ll < 1 || port_ll > 65535) {
        logmsg("v1: 无效 NewProxy 消息");
        v1_send_msg(s, st, '2', "{\"error\":\"invalid proxy\"}");
        return;
    }
    if (ptype[0] && strcmp(ptype, "tcp")) {
        json_escape(name, esc, sizeof(esc));
        snprintf(resp, sizeof(resp),
                 "{\"proxy_name\":\"%s\",\"remote_addr\":\"\",\"error\":\"mini-frps only supports tcp proxy\"}", esc);
        v1_send_msg(s, st, '2', resp);
        return;
    }
    port = (int)port_ll;
    for (i = 0; i < MAX_PROXIES; i++) {
        if (proxies[i].used && (proxies[i].remote_port == port || !strcmp(proxies[i].name, name))) {
            json_escape(name, esc, sizeof(esc));
            snprintf(resp, sizeof(resp),
                     "{\"proxy_name\":\"%s\",\"remote_addr\":\"\",\"error\":\"proxy/port already exists\"}", esc);
            v1_send_msg(s, st, '2', resp);
            return;
        }
    }
    px = alloc_proxy();
    if (!px || s->nproxies >= MAX_PROXIES) {
        v1_send_msg(s, st, '2', "{\"error\":\"too many proxies\"}");
        return;
    }
    fd = create_proxy_listener(port);
    if (fd < 0) {
        json_escape(name, esc, sizeof(esc));
        snprintf(resp, sizeof(resp),
                 "{\"proxy_name\":\"%s\",\"remote_addr\":\"\",\"error\":\"bind failed\"}", esc);
        v1_send_msg(s, st, '2', resp);
        return;
    }
    memset(px, 0, sizeof(*px));
    px->used = 1;
    snprintf(px->name, sizeof(px->name), "%s", name);
    px->remote_port = port;
    px->listen_fd = fd;
    px->owner = NULL;
    px->ym = s;
    px->reg_time = time(NULL);
    s->proxies[s->nproxies++] = px;
    json_escape(name, esc, sizeof(esc));
    snprintf(resp, sizeof(resp),
             "{\"proxy_name\":\"%s\",\"remote_addr\":\"0.0.0.0:%d\",\"error\":\"\"}", esc, port);
    if (v1_send_msg(s, st, '2', resp) < 0) {
        ym_close_session(s, "写入 NewProxyResp 失败");
        return;
    }
    logmsg("proxy [%s] registered on remote port %d (v1)", px->name, port);
}

static void ym_handle_closeproxy(YMSession *s, const char *body) {
    char name[96] = "";
    int i;
    if (!json_str(body, "proxy_name", name, sizeof(name)) || !name[0]) return;
    for (i = 0; i < s->nproxies; i++) {
        Proxy *px = s->proxies[i];
        if (px && px->used && !strcmp(px->name, name)) {
            if (px->listen_fd >= 0) close(px->listen_fd);
            px->used = 0;
            px->listen_fd = -1;
            px->ym = NULL;
            s->proxies[i] = NULL;
            logmsg("proxy [%s] closed by client (v1)", name);
            break;
        }
    }
}

static void ym_send_reqwork(YMSession *s) {
    YMStream *ctl = NULL;
    int i;
    if (!s->used || s->req_inflight || !s->phead) return;
    for (i = 0; i < YM_MAX_STREAMS; i++)
        if (s->st[i].used && s->st[i].role == 1) { ctl = &s->st[i]; break; }
    if (!ctl) return;
    if (v1_send_msg(s, ctl, 'r', "{}") < 0) {
        ym_close_session(s, "写入 ReqWorkConn 失败");
        return;
    }
    s->req_inflight = 1;
    logmsg("v1: 请求工作连接 (proxy %s)", s->phead->proxy ? s->phead->proxy->name : "?");
}

static void ym_add_pending(YMSession *s, Proxy *px, int fd) {
    Pending *p = (Pending *)calloc(1, sizeof(Pending));
    if (!p) { close(fd); return; }
    p->fd = fd;
    p->proxy = px;
    if (s->ptail) s->ptail->next = p;
    else s->phead = p;
    s->ptail = p;
    logmsg("external connection for [%s], pending (v1)", px->name);
    ym_send_reqwork(s);
}

static void ym_ctl_process(YMSession *s, YMStream *st) {
    for (;;) {
        unsigned char *p;
        uint64_t mlen;
        int avail = st->rxlen - st->rxoff;
        int type;
        char *body;
        if (avail < 9) break;
        p = st->rx + st->rxoff;
        type = p[0];
        mlen = ym_get64(p + 1);
        if (mlen > 262144) {
            logmsg("v1: 控制消息过长 %llu", (unsigned long long)mlen);
            ym_close_session(s, "ctl msg too big");
            return;
        }
        if ((uint64_t)avail < 9 + mlen) break;
        body = (char *)malloc((size_t)mlen + 1);
        if (!body) { ym_close_session(s, "oom"); return; }
        memcpy(body, p + 9, (size_t)mlen);
        body[mlen] = 0;
        st->rxoff += 9 + (int)mlen;
        ym_send_win(s, st, 0, (uint32_t)(9 + mlen));
        switch (type) {
        case 'p':
            ym_handle_newproxy(s, st, body);
            break;
        case 'c':
            ym_handle_closeproxy(s, body);
            break;
        case 'h': /* Ping → Pong */
            v1_send_msg(s, st, '4', "{\"error\":\"\"}");
            break;
        case 'o': /* 重复 Login：忽略 */
            break;
        default:
            logmsg("v1: 控制流未知消息类型 0x%02x", (unsigned)type);
            break;
        }
        free(body);
        if (!s->used) return;
    }
    if (st->rxoff == st->rxlen) st->rxoff = st->rxlen = 0;
}

static void ym_handle_login(YMSession *s, YMStream *st, const char *body) {
    char pkey[96] = "", resp[512], run_id[24], key[33], ver[48] = "";
    long long ts = 0;

    if (!json_ll(body, "timestamp", &ts)) {
        v1_send_msg(s, st, '1', "{\"version\":\"0.72.1\",\"run_id\":\"\",\"error\":\"missing timestamp\"}");
        st->close_after_flush = 1;
        return;
    }
    auth_key(token, (int64_t)ts, key);
    if (!json_str(body, "privilege_key", pkey, sizeof(pkey)) || strcmp(pkey, key)) {
        logmsg("v1: 登录鉴权失败 (token 不匹配)");
        v1_send_msg(s, st, '1', "{\"version\":\"0.72.1\",\"run_id\":\"\",\"error\":\"token mismatch\"}");
        st->close_after_flush = 1;
        return;
    }
    gen_run_id(run_id, sizeof(run_id));
    snprintf(s->run_id, sizeof(s->run_id), "%s", run_id);
    s->login_time = time(NULL);
    json_str(body, "version", ver, sizeof(ver));
    snprintf(resp, sizeof(resp), "{\"version\":\"0.72.1\",\"run_id\":\"%s\",\"error\":\"\"}", run_id);
    if (v1_send_msg(s, st, '1', resp) < 0) { ym_close_session(s, "写入 LoginResp 失败"); return; }
    st->c_on = 1; /* 之后控制流数据由传统 AES-128-CFB 加密 */
    logmsg("v1: client login ok, run_id=%s peer=%s client_version=%s", run_id, s->peer, ver[0] ? ver : "?");
}

static void ym_handle_newwork(YMSession *s, YMStream *st, const char *body) {
    Pending *p;
    char esc[256], resp[512], addr[64] = "", pkey[96] = "", key[33];
    long long ts = 0;
    int port = 0;
    char *c;

    if (json_ll(body, "timestamp", &ts)) {
        auth_key(token, (int64_t)ts, key);
        if (!json_str(body, "privilege_key", pkey, sizeof(pkey)) || strcmp(pkey, key)) {
            logmsg("v1: 工作连接鉴权失败");
            v1_send_msg(s, st, 's', "{\"error\":\"token mismatch\"}");
            st->close_after_flush = 1;
            return;
        }
    }
    if (!s->phead) {
        logmsg("v1: 收到 NewWorkConn 但没有待处理的外部连接");
        v1_send_msg(s, st, 's', "{\"error\":\"no pending work\"}");
        st->close_after_flush = 1;
        return;
    }
    p = s->phead;
    s->phead = p->next;
    if (!s->phead) s->ptail = NULL;
    s->req_inflight = 0;

    st->proxy = p->proxy;
    st->ext_fd = p->fd;
    st->start = time(NULL);
    set_nonblock(p->fd);
    ym_tx_ensure(st, 65536);
    peer_str(p->fd, st->peer, sizeof(st->peer));
    c = strrchr(st->peer, ':');
    if (c) {
        int l = (int)(c - st->peer);
        if (l > 63) l = 63;
        memcpy(addr, st->peer, (size_t)l);
        addr[l] = 0;
        port = atoi(c + 1);
    } else {
        snprintf(addr, sizeof(addr), "%s", st->peer);
    }

    json_escape(p->proxy ? p->proxy->name : "", esc, sizeof(esc));
    snprintf(resp, sizeof(resp),
             "{\"proxy_name\":\"%s\",\"src_addr\":\"%s\",\"src_port\":%d,\"dst_addr\":\"\",\"dst_port\":0,\"error\":\"\"}",
             esc, addr, port);
    free(p);
    if (v1_send_msg(s, st, 's', resp) < 0) { ym_close_session(s, "写入 StartWorkConn 失败"); return; }
    logmsg("v1: work conn ready for [%s], peer=%s", st->proxy ? st->proxy->name : "?", st->peer);
    if (s->phead) ym_send_reqwork(s);
}

/* ---------------- 工作流双向转发 ---------------- */
static void ym_work_relay(YMSession *s, YMStream *st) {
    /* 隧道 → 外部：把 rx 写入 ext_fd */
    while (st->ext_fd >= 0 && st->rxlen > st->rxoff) {
        ssize_t w = send(st->ext_fd, (const char *)(st->rx + st->rxoff),
                         (size_t)(st->rxlen - st->rxoff), MSG_NOSIGNAL);
        if (w > 0) {
            st->rxoff += (int)w;
            ym_send_win(s, st, 0, (uint32_t)w);
        } else if (w < 0 && SOCK_EAGAIN()) {
            break;
        } else if (w < 0 && SOCK_EINTR()) {
            continue;
        } else {
            logmsg("v1: 写外部连接失败 (proxy %s): %s", st->proxy ? st->proxy->name : "?", sock_strerror());
            ym_send_hdr(s, YM_WINDOW, YM_RST, st->id, 0);
            ym_free_stream(s, st);
            return;
        }
    }
    if (st->rxoff == st->rxlen) st->rxoff = st->rxlen = 0;

    /* 外部 → 隧道：读 ext_fd 进 tx（随后由 ym_flush_tx 发送） */
    if (st->ext_fd >= 0 && !st->ext_eof && (st->txcap - st->txlen) >= 16384) {
        unsigned char tmp[16384];
        ssize_t n = recv(st->ext_fd, (char *)tmp, sizeof(tmp), 0);
        if (n > 0) {
            if (ym_tx_add(st, tmp, (int)n) < 0) {
                logmsg("v1: 发送缓冲溢出");
                ym_send_hdr(s, YM_WINDOW, YM_RST, st->id, 0);
                ym_free_stream(s, st);
                return;
            }
            st->bytes_in += (unsigned long long)n;
            g_bytes_in += (unsigned long long)n;
        } else if (n == 0) {
            st->ext_eof = 1;
        } else if (!SOCK_EAGAIN() && !SOCK_EINTR()) {
            st->ext_eof = 1;
        }
    }

    /* 外部已 EOF 且待发数据清空 → 给客户端发 FIN，关闭外部连接 */
    if (st->ext_fd >= 0 && st->ext_eof && !st->fin_sent && st->txlen == st->txoff &&
        st->rxlen == st->rxoff) {
        ym_send_hdr(s, YM_WINDOW, YM_FIN, st->id, 0);
        st->fin_sent = 1;
        close(st->ext_fd);
        st->ext_fd = -1;
    }

    /* 客户端已 FIN 且 rx 已写完 → 关闭外部连接写方向 */
    if (st->fin_recv && !st->shut_wr && st->rxlen == st->rxoff && st->ext_fd >= 0) {
        shutdown(st->ext_fd, SHUT_WR);
        st->shut_wr = 1;
    }

    /* 双向收尾完成 → 回收流 */
    if (st->rst || (st->fin_recv && st->fin_sent && st->txlen == st->txoff &&
                    st->rxlen == st->rxoff)) {
        logmsg("v1: 连接结束 [%s] in=%llu out=%llu", st->proxy ? st->proxy->name : "?",
               st->bytes_in, st->bytes_out);
        ym_free_stream(s, st);
    }
}

/* ---------------- 单流状态机 ---------------- */
static void ym_service_stream(YMSession *s, YMStream *st) {
    if (!st->used || !s->used) return;

    if (st->role == 0) {
        unsigned char *p;
        uint64_t mlen;
        int avail = st->rxlen - st->rxoff;
        if (avail < 9) return;
        p = st->rx + st->rxoff;
        mlen = ym_get64(p + 1);
        if (mlen > 65536) {
            logmsg("v1: 首条消息过长 %llu", (unsigned long long)mlen);
            ym_send_hdr(s, YM_WINDOW, YM_RST, st->id, 0);
            ym_free_stream(s, st);
            return;
        }
        if ((uint64_t)avail < 9 + mlen) return;
        {
            int type = p[0];
            char *body = (char *)malloc((size_t)mlen + 1);
            if (!body) { ym_free_stream(s, st); return; }
            memcpy(body, p + 9, (size_t)mlen);
            body[mlen] = 0;
            st->rxoff += 9 + (int)mlen;
            ym_send_win(s, st, 0, (uint32_t)(9 + mlen));
            if (type == 'o') {
                st->role = 1;
                ym_handle_login(s, st, body);
            } else if (type == 'w') {
                st->role = 2;
                ym_handle_newwork(s, st, body);
            } else {
                logmsg("v1: 流首条消息类型异常 0x%02x", (unsigned)type);
                ym_send_hdr(s, YM_WINDOW, YM_RST, st->id, 0);
                free(body);
                ym_free_stream(s, st);
                return;
            }
            free(body);
        }
        if (!s->used || !st->used) return;
    }

    if (st->role == 1) ym_ctl_process(s, st);
    if (!s->used || !st->used) return;
    if (st->role == 2) ym_work_relay(s, st);
    if (!s->used || !st->used) return;

    if (st->txlen > st->txoff) {
        if (ym_flush_tx(s, st) < 0) { ym_close_session(s, "发送失败"); return; }
    }
    if (st->close_after_flush && st->txlen == st->txoff) {
        if (st->role == 2) {
            ym_send_hdr(s, YM_WINDOW, YM_RST, st->id, 0);
            ym_free_stream(s, st);
            return;
        }
        st->fin_sent = 1;
        st->close_after_flush = 0;
        ym_close_session(s, "登录失败关闭");
        return;
    }
}

/* ---------------- yamux 帧处理 ---------------- */
static void ym_dispatch(YMSession *s, int type, int flags, uint32_t sid, uint32_t len,
                        unsigned char *payload) {
    YMStream *st;

    if (type == YM_PING) {
        if (flags & YM_SYN) ym_send_hdr(s, YM_PING, YM_ACK, 0, len);
        return;
    }
    if (type == YM_GOAWAY) {
        logmsg("v1: 对端 yamux goaway code=%u", len);
        ym_close_session(s, "goaway");
        return;
    }
    st = ym_find_stream(s, sid);
    if (!st) {
        if (!(flags & YM_SYN)) return; /* 未知流（已 RST），负载已读丢弃 */
        st = ym_new_stream(s, sid);
        if (!st) {
            ym_send_hdr(s, YM_WINDOW, YM_RST, sid, 0);
            return;
        }
        /* 接受新流：ACK（窗口增量 0，保持 256KB，够用且省内存） */
        ym_send_hdr(s, YM_WINDOW, YM_ACK, sid, 0);
    }
    if (flags & YM_RST) {
        ym_free_stream(s, st);
        return;
    }
    if (type == YM_WINDOW) {
        st->send_win += (long long)len;
    } else if (type == YM_DATA && payload && len > 0) {
        if (ym_stream_rx_data(s, st, payload, (int)len) < 0) {
            logmsg("v1: 流接收缓冲溢出");
            ym_send_hdr(s, YM_WINDOW, YM_RST, sid, 0);
            ym_free_stream(s, st);
            return;
        }
    }
    if (flags & YM_FIN) st->fin_recv = 1;
}

static int ym_pump(YMSession *s) {
    while (s->used) {
        unsigned char h[12];
        int type, flags;
        uint32_t sid, len;
        unsigned char *payload = NULL;
        int i;

        if (!ym_data_avail(s)) break;
        if (ym_raw_read(s, h, 12) < 0) { ym_close_session(s, "读取失败/对端关闭"); return -1; }
        if (h[0] != 0) {
            logmsg("v1: yamux 版本号异常 %u", (unsigned)h[0]);
            ym_close_session(s, "bad yamux version");
            return -1;
        }
        type = h[1];
        flags = ((int)h[2] << 8) | h[3];
        sid = ym_be32(h + 4);
        len = ym_be32(h + 8);
        if (type < YM_DATA || type > YM_GOAWAY) {
            logmsg("v1: yamux 未知帧类型 %d", type);
            ym_close_session(s, "bad frame type");
            return -1;
        }
        if (type == YM_DATA && len > 0) {
            if (len > YM_MAX_FRAME) {
                logmsg("v1: yamux 数据帧过大 %u", len);
                ym_close_session(s, "frame too big");
                return -1;
            }
            payload = (unsigned char *)malloc(len);
            if (!payload) { ym_close_session(s, "oom"); return -1; }
            if (ym_raw_read(s, payload, (int)len) < 0) {
                free(payload);
                ym_close_session(s, "读取负载失败");
                return -1;
            }
        }
        ym_dispatch(s, type, flags, sid, len, payload);
        free(payload);
        if (!s->used) return -1;
        /* 立即推进状态机：例如登录刚完成就要切到 CFB 解密，后到的帧不能按明文解析 */
        for (i = 0; i < YM_MAX_STREAMS; i++)
            if (s->st[i].used) ym_service_stream(s, &s->st[i]);
    }
    return 0;
}

static void ym_service_all(void) {
    int i, j;
    for (i = 0; i < YM_MAX_SESS; i++) {
        YMSession *s = &yms[i];
        if (!s->used) continue;
        ym_pump(s);
        if (!s->used) continue;
        for (j = 0; j < YM_MAX_STREAMS; j++) {
            if (!s->st[j].used) continue;
            ym_service_stream(s, &s->st[j]);
            if (!s->used) break;
        }

    }
}

static void ym_fill_fds(fd_set *rfds, fd_set *wfds, int *maxfd) {
    int i, j;
    for (i = 0; i < YM_MAX_SESS; i++) {
        YMSession *s = &yms[i];
        if (!s->used) continue;
        if (s->fd >= 0) {
            FD_SET(s->fd, rfds);
            if (s->fd > *maxfd) *maxfd = s->fd;
        }
        for (j = 0; j < YM_MAX_STREAMS; j++) {
            YMStream *st = &s->st[j];
            if (!st->used || st->ext_fd < 0) continue;
            if (!st->ext_eof && (st->txcap - st->txlen) >= 16384) {
                FD_SET(st->ext_fd, rfds);
                if (st->ext_fd > *maxfd) *maxfd = st->ext_fd;
            }
            if (st->rxlen > st->rxoff) {
                FD_SET(st->ext_fd, wfds);
                if (st->ext_fd > *maxfd) *maxfd = st->ext_fd;
            }
        }
    }
}

/* ---------------- 会话建立 / 关闭 ---------------- */
#ifdef USE_MBEDTLS
static int ym_tls_init(void) {
    static const char pers[] = "mini-frps";
    unsigned char der[4096];
    int ret;
    if (g_tls_ok) return 0;
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_drbg);
    mbedtls_x509_crt_init(&g_cert);
    mbedtls_pk_init(&g_key);
    ret = mbedtls_ctr_drbg_seed(&g_drbg, mbedtls_entropy_func, &g_entropy,
                                (const unsigned char *)pers, sizeof(pers) - 1);
    if (ret) { logmsg("v1: ctr_drbg_seed 失败 -0x%04x", -ret); return -1; }
    if (tls_cert_file[0] && tls_key_file[0]) {
        ret = mbedtls_x509_crt_parse_file(&g_cert, tls_cert_file);
        if (ret) { logmsg("v1: 读取证书 %s 失败 -0x%04x", tls_cert_file, -ret); return -1; }
        ret = mbedtls_pk_parse_keyfile(&g_key, tls_key_file, NULL, mbedtls_ctr_drbg_random, &g_drbg);
        if (ret) { logmsg("v1: 读取私钥 %s 失败 -0x%04x", tls_key_file, -ret); return -1; }
    } else {
        /* 自签 ECDSA P-256 证书（frpc 未配 CA 时默认 InsecureSkipVerify，随机证书即可） */
        mbedtls_x509write_cert wc;
        unsigned char serial[8];
        char nb[20], na[20];
        time_t now = time(NULL);
        time_t exp = now + (time_t)3650 * 86400;
        struct tm t1, t2;
        memset(&t1, 0, sizeof(t1));
        memset(&t2, 0, sizeof(t2));
        gmtime_r(&now, &t1);
        gmtime_r(&exp, &t2);
        snprintf(nb, sizeof(nb), "%04d%02d%02d%02d%02d%02d", t1.tm_year + 1900, t1.tm_mon + 1,
                 t1.tm_mday, t1.tm_hour, t1.tm_min, t1.tm_sec);
        snprintf(na, sizeof(na), "%04d%02d%02d%02d%02d%02d", t2.tm_year + 1900, t2.tm_mon + 1,
                 t2.tm_mday, t2.tm_hour, t2.tm_min, t2.tm_sec);
        ret = mbedtls_pk_setup(&g_key, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
        if (!ret)
            ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(g_key),
                                      mbedtls_ctr_drbg_random, &g_drbg);
        if (ret) { logmsg("v1: 生成 TLS 密钥失败 -0x%04x", -ret); return -1; }
        get_random(serial, sizeof(serial));
        serial[0] = (unsigned char)((serial[0] & 0x7f) | 0x01);
        mbedtls_x509write_crt_init(&wc);
        mbedtls_x509write_crt_set_version(&wc, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&wc, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&wc, &g_key);
        mbedtls_x509write_crt_set_issuer_key(&wc, &g_key);
        ret = mbedtls_x509write_crt_set_subject_name(&wc, "CN=mini-frps");
        if (!ret) ret = mbedtls_x509write_crt_set_issuer_name(&wc, "CN=mini-frps");
        if (!ret) ret = mbedtls_x509write_crt_set_serial_raw(&wc, serial, sizeof(serial));
        if (!ret) ret = mbedtls_x509write_crt_set_validity(&wc, nb, na);
        if (!ret) ret = mbedtls_x509write_crt_set_basic_constraints(&wc, 0, 0);
        if (!ret) ret = mbedtls_x509write_crt_set_subject_key_identifier(&wc);
        if (!ret) ret = mbedtls_x509write_crt_set_authority_key_identifier(&wc);
        if (!ret) {
            int n = mbedtls_x509write_crt_der(&wc, der, sizeof(der),
                                              mbedtls_ctr_drbg_random, &g_drbg);
            if (n < 0) ret = n;
            else ret = mbedtls_x509_crt_parse_der(&g_cert, der + sizeof(der) - n, (size_t)n);
        }
        mbedtls_x509write_crt_free(&wc);
        if (ret) { logmsg("v1: 生成自签证书失败 -0x%04x", -ret); return -1; }
    }
    mbedtls_ssl_config_init(&g_ssl_conf);
    ret = mbedtls_ssl_config_defaults(&g_ssl_conf, MBEDTLS_SSL_IS_SERVER,
                                      MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret) { logmsg("v1: ssl_config_defaults 失败 -0x%04x", -ret); return -1; }
    mbedtls_ssl_conf_rng(&g_ssl_conf, mbedtls_ctr_drbg_random, &g_drbg);
    mbedtls_ssl_conf_authmode(&g_ssl_conf, MBEDTLS_SSL_VERIFY_NONE);
    ret = mbedtls_ssl_conf_own_cert(&g_ssl_conf, &g_cert, &g_key);
    if (ret) { logmsg("v1: ssl_conf_own_cert 失败 -0x%04x", -ret); return -1; }
    g_tls_ok = 1;
    logmsg("v1: TLS 就绪 (%s)", tls_cert_file[0] ? "证书文件" : "自签 ECDSA P-256");
    return 0;
}
#endif

static YMSession *ym_alloc_session(void) {
    int i;
    for (i = 0; i < YM_MAX_SESS; i++)
        if (!yms[i].used) return &yms[i];
    return NULL;
}

static void ym_session_start(int fd, int tls, const unsigned char *pre, int prelen) {
    YMSession *s = ym_alloc_session();
    int i;
    if (!s) { logmsg("v1: 会话数已达上限"); close(fd); return; }
    memset(s, 0, sizeof(*s));
    s->used = 1;
    s->fd = fd;
    s->tls = tls;
    s->login_time = time(NULL);
    for (i = 0; i < YM_MAX_STREAMS; i++) s->st[i].ext_fd = -1;
    /* 建连时已预读的字节放回缓冲：明文路径由 ym_raw_read 消费；TLS 路径由 bio_recv 先还给 mbedtls */
    if (pre && prelen > 0 && prelen <= (int)sizeof(s->pre)) {
        memcpy(s->pre, pre, (size_t)prelen);
        s->prelen = prelen;
    }
#ifdef USE_MBEDTLS
    if (tls) {
        int ret;
        if (ym_tls_init() < 0) goto fail;
        mbedtls_ssl_init(&s->ssl);
        s->ssl_ok = 1;
        if (mbedtls_ssl_setup(&s->ssl, &g_ssl_conf) != 0) {
            logmsg("v1: ssl_setup 失败");
            goto fail;
        }
        mbedtls_ssl_set_bio(&s->ssl, s, ym_tls_bio_send, ym_tls_bio_recv, NULL);
        set_timeout(fd, 15);
        while ((ret = mbedtls_ssl_handshake(&s->ssl)) != 0) {
            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
            logmsg("v1: TLS 握手失败 (-0x%04x)", -ret);
            goto fail;
        }
    }
#else
    if (tls) { logmsg("v1: 本程序编译时未启用 TLS"); goto fail; }
#endif
    set_timeout(fd, 5); /* 阻塞读最长 5 秒，避免半包把主循环卡死 */
    peer_str(fd, s->peer, sizeof(s->peer));
    frp_v1_ctrl_key(token, s->v1_key);
    logmsg("v1: 新会话 peer=%s tls=%d", s->peer, tls);
    return;
fail:
#ifdef USE_MBEDTLS
    if (s->ssl_ok) { mbedtls_ssl_free(&s->ssl); s->ssl_ok = 0; }
#endif
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    for (i = 0; i < YM_MAX_STREAMS; i++) s->st[i].ext_fd = -1;
    close(fd);
}

static void ym_close_session(YMSession *s, const char *why) {
    int i;
    Pending *p;
    if (!s->used) return;
    for (i = 0; i < YM_MAX_STREAMS; i++) {
        YMStream *st = &s->st[i];
        if (!st->used) continue;
        if (st->ext_fd >= 0) close(st->ext_fd);
        free(st->rx);
        free(st->tx);
        memset(st, 0, sizeof(*st));
        st->ext_fd = -1;
    }
    for (i = 0; i < s->nproxies; i++) {
        Proxy *px = s->proxies[i];
        if (!px) continue;
        if (px->listen_fd >= 0) close(px->listen_fd);
        px->used = 0;
        px->listen_fd = -1;
        px->ym = NULL;
        s->proxies[i] = NULL;
    }
    p = s->phead;
    while (p) {
        Pending *n = p->next;
        if (p->fd >= 0) close(p->fd);
        free(p);
        p = n;
    }
#ifdef USE_MBEDTLS
    if (s->ssl_ok) {
        mbedtls_ssl_close_notify(&s->ssl);
        mbedtls_ssl_free(&s->ssl);
        s->ssl_ok = 0;
    }
#endif
    if (s->fd >= 0) close(s->fd);
    logmsg("v1: 会话关闭 (%s) run_id=%s", why ? why : "", s->run_id);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    for (i = 0; i < YM_MAX_STREAMS; i++) s->st[i].ext_fd = -1;
    status_write();
}

static void ym_shutdown_all(void) {
    int i;
    for (i = 0; i < YM_MAX_SESS; i++)
        if (yms[i].used) ym_close_session(&yms[i], "shutdown");
}

static void ym_init(void) {
    int i, j;
    memset(yms, 0, sizeof(yms));
    for (i = 0; i < YM_MAX_SESS; i++) {
        yms[i].fd = -1;
        for (j = 0; j < YM_MAX_STREAMS; j++) yms[i].st[j].ext_fd = -1;
    }
}

/* ---------------- 状态输出（拼进 status_write 的 clients/connections 数组） ---------------- */
static void ym_clients_json(FILE *f, int *first) {
    int i;
    for (i = 0; i < YM_MAX_SESS; i++) {
        YMSession *s = &yms[i];
        char esc[160], pesc[160];
        if (!s->used || !s->run_id[0]) continue;
        json_escape(s->run_id, esc, sizeof(esc));
        json_escape(s->peer, pesc, sizeof(pesc));
        fprintf(f, "%s\n    {\"run_id\": \"%s\", \"peer\": \"%s\", \"connected_at\": %lld, \"proxies\": %d, \"protocol\": \"v1\"}",
                *first ? "" : ",", esc, pesc, (long long)s->login_time, s->nproxies);
        *first = 0;
    }
}

static void ym_conns_json(FILE *f, int *first, int *count) {
    int i, j;
    time_t now = time(NULL);
    for (i = 0; i < YM_MAX_SESS; i++) {
        YMSession *s = &yms[i];
        if (!s->used) continue;
        for (j = 0; j < YM_MAX_STREAMS; j++) {
            YMStream *st = &s->st[j];
            char esc[160], pesc[160];
            if (!st->used || st->role != 2 || st->ext_fd < 0) continue;
            json_escape(st->proxy ? st->proxy->name : "", esc, sizeof(esc));
            json_escape(st->peer, pesc, sizeof(pesc));
            fprintf(f, "%s\n    {\"proxy\": \"%s\", \"peer\": \"%s\", \"started_at\": %lld, \"duration\": %lld, \"bytes_in\": %llu, \"bytes_out\": %llu, \"protocol\": \"v1\"}",
                    *first ? "" : ",", esc, pesc, (long long)st->start,
                    (long long)(now - st->start), st->bytes_in, st->bytes_out);
            *first = 0;
            (*count)++;
        }
    }
}
