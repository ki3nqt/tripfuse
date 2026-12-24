/*
 * nginx module for the tripfuse request inspection engine.
 *
 * Request:  access phase  -> phase 1, read body, phase 2
 * Response: header filter -> phase 3; body filter -> phase 4 (body held back)
 * Log:      log phase     -> phase 5, error log lines, client tracking
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include "tripfuse.h"

#define MODE_OFF     0
#define MODE_DETECT  1
#define MODE_ON      2

#define PQC_OFF      0
#define PQC_LOG      1
#define PQC_REQUIRE  2

#define PATH_WORDS   4      /* 256-bit map of distinct paths */

#define FETCHES      128    /* remembered downloads of decoy files, */
#define FETCHES_FILE 16     /* of one file, */
#define FETCHES_SENT 8      /* and in one event */
#define FILES        64     /* files whose downloads are counted */

/* Why a request was refused, or would have been. */
enum { NO_REASON, REASON_RULE, REASON_HELD, REASON_DECOY, REASON_DENIED, REASON_PQC, REASON_SIZE, REASON_ERROR,
       REASON_CREDENTIAL, REASON_TIME, REASONS };
static ngx_str_t  reasons[] = {
    ngx_null_string, ngx_string("rule"), ngx_string("held"), ngx_string("decoy"), ngx_string("denied"),
    ngx_string("key_exchange"), ngx_string("size"), ngx_string("error"),
    ngx_string("decoy_credential"), ngx_string("time")
};

enum { PASSED, DETECTED, BLOCKED, ANSWERED, ACTIONS };
static ngx_str_t  actions[] = { ngx_string("passed"), ngx_string("detected"), ngx_string("blocked"), ngx_string("answered") };

/* Of a look at who sends the request. */
static ngx_str_t  results[] = { ngx_string("verified"), ngx_string("claimed"), ngx_string("invalid") };

/* Upper ends of the ranges of inspection time, in microseconds. */
static const ngx_uint_t  ranges[] = { 50, 100, 250, 500, 1000, 2500, 5000, 10000, 50000, 250000 };
#define TIMED        16     /* one request in so many is timed: the clock is not free */
#define RANGES       (sizeof(ranges) / sizeof(ranges[0]))
/* What passed without being looked at. */
enum { REQUEST_REST, RESPONSE_REST, RESPONSE_COMPRESSED, UNREADS };
#define RULES        2048   /* counted one by one */

/* Written by all workers, also by old ones after a reload. */
typedef struct {
    ngx_atomic_t     requests[ACTIONS][REASONS];
    ngx_atomic_t     took[RANGES + 1];
    ngx_atomic_t     took_sum;            /* microseconds; with 32 bits it starts anew after 72 minutes,
                                             which Prometheus takes for a restart */
    ngx_atomic_t     errors;
    ngx_atomic_t     other_rules;
    ngx_atomic_t     agents[3];           /* verified, claimed, invalid */
    ngx_atomic_t     unread[UNREADS];
    struct {
        ngx_atomic_t  id;                 /* 0 if free */
        ngx_atomic_t  hits;
    }                rules[RULES];
} metrics_t;

typedef struct {
    ngx_shm_zone_t  *metrics;             /* NULL: nothing is counted */
    ngx_flag_t       body_warned;
} main_conf_t;

typedef struct {
    ngx_uint_t  is_file;
    ngx_str_t   value;
} source_t;

typedef struct {
    ngx_shm_zone_t  *zone;
    ngx_uint_t       paths;
    ngx_uint_t       errors;
    ngx_uint_t       hits;
    time_t           window;
    time_t           hold;
} tracker_conf_t;

typedef struct {
    ngx_uint_t      mode;
    ngx_array_t    *sources;     /* source_t */
    tf_rules       *rules;
    ngx_str_t       agents;
    ngx_flag_t      fail_open;
    ngx_msec_t      time_limit;  /* 0 for none */
    ngx_uint_t      pqc;
    ngx_array_t    *decoys;      /* ngx_str_t */
    ngx_array_t    *decoy_files; /* ngx_keyval_t: path or "rule ID", file */
    ngx_str_t       decoy_secret;
    ngx_uint_t      decoy_use;   /* what follows when a planted value comes back */
    tf_decoys      *planted;
    tf_list        *allow;
    tf_list        *deny;
    tracker_conf_t *tracker;
} loc_conf_t;

typedef struct {
    ngx_rbtree_node_t  node;     /* key = crc32 of addr */
    ngx_queue_t        queue;
    u_char             addr[16];
    time_t             window_start;
    time_t             held_until;
    time_t             watched_until;
    uint64_t           paths[PATH_WORDS];
    uint32_t           errors;
    uint32_t           hits;
} client_t;

typedef struct {
    ngx_rbtree_t       tree;
    ngx_rbtree_node_t  sentinel;
    ngx_queue_t        lru;
    ngx_uint_t         clients;
    ngx_uint_t         evicted[2];         /* others, and clients that were held */
    ngx_uint_t         holds[2];           /* real ones, and in detection mode */
    tf_fetch           fetches[FETCHES];   /* free if `file` is 0 */
    struct {
        uint64_t       file;
        uint64_t       downloads;
        time_t         when;
    }                  files[FILES];       /* the same */
} tracker_sh_t;

/* What is known about a request, by how long it holds. Put a new member where
 * it dies with the thing that it describes. */

/* One look at the request with one set of rules. An internal redirect to a
 * location with other rules, or a new address of the client, starts another
 * one, and all of this begins at zero. */
typedef struct {
    tf_tx        *tx;
    tf_rules     *rules;
    ngx_uint_t    mode;
    ngx_msec_t    time_limit;
    ngx_chain_t  *held;          /* response body held for inspection */
    ngx_chain_t **last;
    size_t        held_size;
    unsigned      begun:1;       /* inspection, not only a look at the agent */
    unsigned      body_read:1;
    unsigned      waiting_body:1;
    unsigned      request_done:1;
    unsigned      headers_seen:1;
    unsigned      holding:1;
    unsigned      credential:1;  /* a planted value was seen */
    unsigned      late:1;        /* the time was up, and the log says so */

    /* The rest is judged again in every location. */
    loc_conf_t   *conf;          /* of the last location that inspected */
    ngx_str_t     uri;           /* last one compared with the decoys */
    unsigned      trusted:1;     /* on the allow list: never held */
    unsigned      client_held:1;
    unsigned      decoy:1;
    unsigned      sending:1;     /* a decoy file, if no rule objects */
} pass_t;

/* What the address of the client and a list of agents say about it. */
typedef struct {
    ngx_str_t     addr;
    ngx_str_t     agent;         /* who it is, or why that is not proved */
    ngx_str_t     kind;          /* proved */
    unsigned      verified:1;
    unsigned      claimed:1;
    unsigned      watched:1;     /* used a planted value lately */
} who_t;

/* The request itself. Nothing here is ever reset. */
typedef struct {
    pass_t        pass;
    who_t         who;
    ngx_str_t     agent_claim;   /* proved or claimed; from a header, whatever the address */
    ngx_uint_t    reason;        /* the last one, also from an earlier pass */
    uint32_t      earlier;       /* rule that matched in an earlier pass */
    uint64_t      spent;         /* nanoseconds, in earlier passes */
    loc_conf_t   *counted;       /* the last location that has a tracker */
    ngx_str_t     redirect;      /* Location of a refusal, until it is sent */
    tf_fetch     *fetched_by;
    ngx_uint_t    fetched_n;
    int64_t       downloads;     /* of the same files, -1 if not known */
    ngx_str_t     decoy_key;     /* name of the planted value that the sender chose to use */
    unsigned      blocked:1;
    unsigned      answered:1;    /* with a decoy file */
    unsigned      lured:1;       /* perhaps sent by way of a link */
    unsigned      timed:1;       /* for the metrics */
    unsigned      pqc_log:1;
    unsigned      pqc:2;         /* 0 unknown, 1 classical, 2 post-quantum */
} ctx_t;

static ngx_int_t init(ngx_conf_t *cf);
static ngx_int_t add_variables(ngx_conf_t *cf);
static void *create_main_conf(ngx_conf_t *cf);
static void *create_conf(ngx_conf_t *cf);
static char *set_metrics(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *merge_conf(ngx_conf_t *cf, void *parent, void *child);
static char *set_source(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_tracker(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_decoy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_decoy_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_decoy_answer(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_agents(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *set_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);

static ngx_http_output_header_filter_pt  next_header_filter;
static ngx_http_output_body_filter_pt    next_body_filter;

static ngx_conf_enum_t  modes[] = {
    { ngx_string("off"), MODE_OFF },
    { ngx_string("detect"), MODE_DETECT },
    { ngx_string("on"), MODE_ON },
    { ngx_null_string, 0 }
};
static ngx_conf_enum_t  pqc_modes[] = {
    { ngx_string("off"), PQC_OFF },
    { ngx_string("log"), PQC_LOG },
    { ngx_string("require"), PQC_REQUIRE },
    { ngx_null_string, 0 }
};

enum { USE_REFUSE, USE_WATCH };
static ngx_conf_enum_t  decoy_uses[] = {
    { ngx_string("refuse"), USE_REFUSE },
    { ngx_string("watch"), USE_WATCH },
    { ngx_null_string, 0 }
};

#define ANYWHERE  NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF

static ngx_command_t  commands[] = {
    { ngx_string("tripfuse"), ANYWHERE|NGX_CONF_TAKE1, ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, mode), modes },
    { ngx_string("tripfuse_rules_file"), ANYWHERE|NGX_CONF_TAKE1, set_source,
      NGX_HTTP_LOC_CONF_OFFSET, 0, (void *) 1 },
    { ngx_string("tripfuse_rules"), ANYWHERE|NGX_CONF_TAKE1, set_source,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("tripfuse_agents"), ANYWHERE|NGX_CONF_TAKE1, set_agents,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("tripfuse_fail_open"), ANYWHERE|NGX_CONF_FLAG, ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, fail_open), NULL },
    { ngx_string("tripfuse_time_limit"), ANYWHERE|NGX_CONF_TAKE1, ngx_conf_set_msec_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, time_limit), NULL },
    { ngx_string("tripfuse_pqc"), ANYWHERE|NGX_CONF_TAKE1, ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, pqc), pqc_modes },
    { ngx_string("tripfuse_decoy"), ANYWHERE|NGX_CONF_1MORE, set_decoy,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    /* Not in a location: a planted value has to be noticed everywhere. */
    { ngx_string("tripfuse_decoy_file"), NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE2, set_decoy_file,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("tripfuse_decoy_secret"), NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE1, ngx_conf_set_str_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, decoy_secret), NULL },
    { ngx_string("tripfuse_decoy_answer"), NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_CONF_TAKE2, set_decoy_answer,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("tripfuse_decoy_use"), ANYWHERE|NGX_CONF_TAKE1, ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, decoy_use), decoy_uses },
    { ngx_string("tripfuse_allow"), ANYWHERE|NGX_CONF_1MORE, set_list,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, allow), NULL },
    { ngx_string("tripfuse_deny"), ANYWHERE|NGX_CONF_1MORE, set_list,
      NGX_HTTP_LOC_CONF_OFFSET, offsetof(loc_conf_t, deny), NULL },
    { ngx_string("tripfuse_tracker_zone"), NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE1, set_zone,
      0, 0, NULL },
    { ngx_string("tripfuse_tracker"), ANYWHERE|NGX_CONF_1MORE, set_tracker,
      NGX_HTTP_LOC_CONF_OFFSET, 0, NULL },
    { ngx_string("tripfuse_metrics"), NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS, set_metrics,
      NGX_HTTP_MAIN_CONF_OFFSET, 0, NULL },
    ngx_null_command
};

static ngx_http_module_t  module_ctx = {
    add_variables, init, create_main_conf, NULL, NULL, NULL, create_conf, merge_conf
};

ngx_module_t  ngx_http_tripfuse_module = {
    NGX_MODULE_V1, &module_ctx, commands, NGX_HTTP_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};


static tf_str
str(ngx_str_t s)
{
    tf_str  r;

    r.data = s.data;
    r.len = s.len;
    return r;
}


/* -------------------------------------------------------------- metrics */

/* The rule that refused the request, or would have. 0 if there is none. */
static uint32_t
matched_rule(ctx_t *ctx)
{
    tf_verdict  v;

    tf_tx_verdict(ctx->pass.tx, 0, &v);
    if (v.action == 0) {
        tf_tx_verdict(ctx->pass.tx, 1, &v);
    }
    return v.action ? v.rule : 0;
}


static metrics_t *
metrics(ngx_http_request_t *r)
{
    main_conf_t  *mcf = ngx_http_get_module_main_conf(r, ngx_http_tripfuse_module);

    return mcf->metrics ? mcf->metrics->data : NULL;
}


/* Ids come from the configuration, so a client cannot fill the table. */
static void
count_rule(metrics_t *m, ngx_atomic_uint_t id)
{
    ngx_uint_t  i, at = (ngx_uint_t) ((uint32_t) id * 2654435769u) >> 21;

    for (i = 0; i < 32; i++, at = (at + 1) % RULES) {
        if (m->rules[at].id == id || (m->rules[at].id == 0 && ngx_atomic_cmp_set(&m->rules[at].id, 0, id))
            || m->rules[at].id == id)
        {
            (void) ngx_atomic_fetch_add(&m->rules[at].hits, 1);
            return;
        }
    }
    (void) ngx_atomic_fetch_add(&m->other_rules, 1);
}


static void
count_unread(ngx_http_request_t *r, ngx_uint_t what)
{
    metrics_t  *m = metrics(r);

    if (m) {
        (void) ngx_atomic_fetch_add(&m->unread[what], 1);
    }
}


static ngx_uint_t
action_of(ctx_t *ctx)
{
    return ctx->blocked ? BLOCKED : ctx->answered ? ANSWERED : (ctx->reason || matched_rule(ctx) || ctx->earlier) ? DETECTED : PASSED;
}


static ngx_uint_t
reason_of(ctx_t *ctx)
{
    return (ctx->reason == NO_REASON && (matched_rule(ctx) || ctx->earlier)) ? REASON_RULE : ctx->reason;
}


static void
count_request(ngx_http_request_t *r, ctx_t *ctx)
{
    uint64_t    us;
    metrics_t  *m = metrics(r);
    ngx_uint_t  i;

    if (m == NULL) {
        return;
    }
    (void) ngx_atomic_fetch_add(&m->requests[action_of(ctx)][reason_of(ctx)], 1);
    if (ctx->who.verified || ctx->who.claimed || ctx->who.agent.len) {
        (void) ngx_atomic_fetch_add(&m->agents[ctx->who.verified ? 0 : ctx->who.claimed ? 1 : 2], 1);
    }
    if (ctx->pass.tx && ctx->timed) {
        us = tf_tx_time_spent(ctx->pass.tx) / 1000;
        for (i = 0; i < RANGES && us > ranges[i]; i++) { /* void */ }
        (void) ngx_atomic_fetch_add(&m->took[i], 1);
        (void) ngx_atomic_fetch_add(&m->took_sum, (ngx_atomic_int_t) us);
    }
}


/* ------------------------------------------------------- client tracking */

static void
client_insert(ngx_rbtree_node_t *temp, ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t  **p;

    for ( ;; ) {
        if (node->key != temp->key) {
            p = (node->key < temp->key) ? &temp->left : &temp->right;
        } else {
            p = (ngx_memcmp(((client_t *) node)->addr, ((client_t *) temp)->addr, 16) < 0)
                ? &temp->left : &temp->right;
        }
        if (*p == sentinel) {
            break;
        }
        temp = *p;
    }
    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


/* All 16 bytes, IPv4 as ::ffff:a.b.c.d. */
static ngx_uint_t
full_addr(ngx_http_request_t *r, u_char *addr)
{
    struct sockaddr  *sa = r->connection->sockaddr;

    ngx_memzero(addr, 16);
    if (sa->sa_family == AF_INET) {
        addr[10] = addr[11] = 0xff;
        ngx_memcpy(addr + 12, &((struct sockaddr_in *) sa)->sin_addr, 4);
        return 1;
    }
#if (NGX_HAVE_INET6)
    if (sa->sa_family == AF_INET6) {
        ngx_memcpy(addr, &((struct sockaddr_in6 *) sa)->sin6_addr, 16);
        return 1;
    }
#endif
    return 0;
}


/* IPv4 address, or the /64 of an IPv6 address: one client owns all of it.
 * Locations in detection mode keep their own books, in byte 8, which is zero
 * in both kinds of address. So a trial can never hold a client for real. */
static ngx_uint_t
client_addr(ngx_http_request_t *r, loc_conf_t *conf, u_char *addr)
{
    static const u_char  mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

    if (!full_addr(r, addr)) {
        return 0;
    }
    if (ngx_memcmp(addr, mapped, 12) != 0) {
        ngx_memzero(addr + 8, 8);
    }
    addr[8] = (conf->mode == MODE_DETECT);
    return 1;
}


/* Call with the zone locked. Returns NULL if absent and not created. */
static client_t *
client_find(tracker_conf_t *t, u_char *addr, ngx_uint_t create)
{
    int                 rc;
    time_t              now;
    client_t           *c;
    ngx_uint_t          i;
    ngx_queue_t        *q;
    tracker_sh_t       *sh = t->zone->data;
    ngx_slab_pool_t    *pool = (ngx_slab_pool_t *) t->zone->shm.addr;
    ngx_rbtree_key_t    key = ngx_crc32_short(addr, 16);
    ngx_rbtree_node_t  *n = sh->tree.root;

    now = ngx_time();

    while (n != sh->tree.sentinel) {
        if (key != n->key) {
            n = (key < n->key) ? n->left : n->right;
            continue;
        }
        c = (client_t *) n;
        rc = ngx_memcmp(addr, c->addr, 16);
        if (rc == 0) {
            ngx_queue_remove(&c->queue);
            ngx_queue_insert_head(&sh->lru, &c->queue);
            return c;
        }
        n = (rc < 0) ? n->left : n->right;
    }

    if (!create) {
        return NULL;
    }

    c = ngx_slab_alloc_locked(pool, sizeof(client_t));
    if (c != NULL) {
        sh->clients++;
    }

    if (c == NULL && !ngx_queue_empty(&sh->lru)) {
        /* Make room: the oldest entry, preferring one that is not held. A
         * hold in detection mode has no effect and may go. */
        q = ngx_queue_last(&sh->lru);
        for (i = 0; i < 16 && ngx_queue_prev(q) != ngx_queue_sentinel(&sh->lru); i++) {
            c = ngx_queue_data(q, client_t, queue);
            if ((c->held_until <= now && c->watched_until <= now) || c->addr[8]) {
                break;
            }
            q = ngx_queue_prev(q);
        }
        c = ngx_queue_data(q, client_t, queue);
        ngx_queue_remove(q);
        ngx_rbtree_delete(&sh->tree, &c->node);
        sh->evicted[c->held_until > now && !c->addr[8]]++;
    }
    if (c == NULL) {
        return NULL;
    }

    ngx_memzero(c, sizeof(client_t));
    c->node.key = key;
    ngx_memcpy(c->addr, addr, 16);
    c->window_start = now;
    ngx_rbtree_insert(&sh->tree, &c->node);
    ngx_queue_insert_head(&sh->lru, &c->queue);
    return c;
}


static ngx_uint_t
count_paths(client_t *c)
{
    ngx_uint_t  i, n = 0;

    for (i = 0; i < PATH_WORDS; i++) {
        n += __builtin_popcountll(c->paths[i]);
    }
    return n;
}


static void
set_number(tf_tx *tx, const char *name, ngx_uint_t n)
{
    u_char  buf[NGX_INT_T_LEN];
    tf_str  s;

    s.data = buf;
    s.len = ngx_sprintf(buf, "%ui", n) - buf;
    tf_tx_set(tx, name, s);
}


/* Before the rules: is this client held, and what has it done lately? */
static void
tracker_check(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    u_char            addr[16];
    client_t         *c;
    ngx_uint_t        paths = 0, errors = 0, hits = 0;
    ngx_slab_pool_t  *pool;

    if (conf->tracker == NULL || conf->tracker->zone == NULL || ctx->pass.trusted || !client_addr(r, conf, addr)) {
        return;
    }
    pool = (ngx_slab_pool_t *) conf->tracker->zone->shm.addr;

    ngx_shmtx_lock(&pool->mutex);
    c = client_find(conf->tracker, addr, 0);
    if (c != NULL) {
        ctx->pass.client_held = (c->held_until > ngx_time());
        ctx->who.watched |= (c->watched_until > ngx_time());
        if (ngx_time() - c->window_start < conf->tracker->window) {
            paths = count_paths(c);
            errors = c->errors;
            hits = c->hits;
        }
    }
    ngx_shmtx_unlock(&pool->mutex);

    set_number(ctx->pass.tx, "client_held", ctx->pass.client_held);
    set_number(ctx->pass.tx, "client_watched", ctx->who.watched);
    set_number(ctx->pass.tx, "client_paths", paths);
    set_number(ctx->pass.tx, "client_errors", errors);
    set_number(ctx->pass.tx, "client_hits", hits);
}


/* Hold the client before it gets an answer, so that its next request, perhaps
 * in another worker, already meets the hold. */
static void
tracker_hold(ngx_http_request_t *r, loc_conf_t *conf, const char *why)
{
    u_char            addr[16];
    client_t         *c;
    ngx_uint_t        newly = 0;
    tracker_conf_t   *t = conf->tracker;
    ngx_slab_pool_t  *pool;

    if (t == NULL || t->zone == NULL || !client_addr(r, conf, addr)) {
        return;
    }
    pool = (ngx_slab_pool_t *) t->zone->shm.addr;

    ngx_shmtx_lock(&pool->mutex);
    c = client_find(t, addr, 1);
    if (c != NULL && c->held_until <= ngx_time()) {
        c->held_until = ngx_time() + t->hold;
        ((tracker_sh_t *) t->zone->data)->holds[conf->mode != MODE_ON]++;
        newly = 1;
    }
    ngx_shmtx_unlock(&pool->mutex);

    if (newly) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: client %s for %T s: %s",
                      conf->mode == MODE_ON ? "held" : "would be held", t->hold, why);
    }
}


/* The other way to deal with a client that used a planted value: it notices
 * nothing, and what it does from now on is reported. */
static void
tracker_watch(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    u_char            addr[16];
    client_t         *c;
    ngx_uint_t        newly = 0;
    tracker_conf_t   *t = conf->tracker;
    ngx_slab_pool_t  *pool;

    ctx->who.watched = 1;
    if (t == NULL || t->zone == NULL || !client_addr(r, conf, addr)) {
        return;
    }
    pool = (ngx_slab_pool_t *) t->zone->shm.addr;

    ngx_shmtx_lock(&pool->mutex);
    c = client_find(t, addr, 1);
    if (c != NULL) {
        newly = (c->watched_until <= ngx_time());
        c->watched_until = ngx_time() + t->hold;
    }
    ngx_shmtx_unlock(&pool->mutex);

    if (newly) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: client watched for %T s", t->hold);
    }
}


/* Remember who downloaded a decoy file. When there is no room, the oldest entry
 * goes: one of the same file if that has many, so that a file everybody asks
 * for does not push out the others. */
static void
fetch_add(ngx_http_request_t *r, tracker_conf_t *t, uint64_t file)
{
    u_char            addr[16];
    tf_fetch         *f, *oldest = NULL, *own = NULL;
    ngx_uint_t        i, k, n = 0;
    tracker_sh_t     *sh;
    ngx_slab_pool_t  *pool;

    if (t == NULL || t->zone == NULL || !full_addr(r, addr)) {
        return;
    }
    sh = t->zone->data;
    f = sh->fetches;
    pool = (ngx_slab_pool_t *) t->zone->shm.addr;

    ngx_shmtx_lock(&pool->mutex);
    /* A new file takes the place of the one that nobody asked for the longest:
     * its id has changed with the secret, perhaps. A free one has the time 0. */
    for (i = 0, k = 0; i < FILES && sh->files[i].file != file; i++) {
        if (sh->files[i].when < sh->files[k].when) {
            k = i;
        }
    }
    if (i == FILES) {
        i = k;
        sh->files[i].file = file;
        sh->files[i].downloads = 0;
    }
    sh->files[i].downloads++;
    sh->files[i].when = ngx_time();
    for (i = 0; i < FETCHES; i++) {
        if (f[i].file == file) {
            if (ngx_memcmp(f[i].addr, addr, 16) == 0) {
                own = &f[i];
                n = FETCHES_FILE;
                break;
            }
            n++;
            if (own == NULL || f[i].when < own->when) {
                own = &f[i];
            }
        }
        if (oldest == NULL || f[i].when < oldest->when) {
            oldest = &f[i];     /* a free one has the time 0 */
        }
    }
    f = (n >= FETCHES_FILE) ? own : oldest;
    ngx_memcpy(f->addr, addr, 16);
    f->file = file;
    f->when = ngx_time();
    ngx_shmtx_unlock(&pool->mutex);
}


/* Who downloaded one of these files, latest first. */
static void
fetch_find(ngx_http_request_t *r, tracker_conf_t *t, ctx_t *ctx, uint64_t *files, ngx_uint_t n)
{
    tf_fetch         *f, *next, *found;
    ngx_uint_t        i, k, m = 0;
    tracker_sh_t     *sh;
    ngx_slab_pool_t  *pool;

    if (t == NULL || t->zone == NULL) {
        return;
    }
    found = ngx_palloc(r->pool, sizeof(tf_fetch) * (FETCHES_SENT + 1));
    if (found == NULL) {
        return;
    }
    ctx->downloads = -1;
    sh = t->zone->data;
    f = sh->fetches;
    pool = (ngx_slab_pool_t *) t->zone->shm.addr;

    ngx_shmtx_lock(&pool->mutex);
    for (i = 0; i < FILES && sh->files[i].file != 0; i++) {
        for (k = 0; k < n && files[k] != sh->files[i].file; k++) { /* void */ }
        if (k < n) {
            ctx->downloads = ngx_max(ctx->downloads, 0) + (int64_t) sh->files[i].downloads;
        }
    }
    for (i = 0; i < FETCHES; i++) {
        next = &f[i];
        for (k = 0; k < n && files[k] != next->file; k++) { /* void */ }
        if (k == n || next->file == 0) {
            continue;
        }
        /* One place more than is sent takes what falls off the end. */
        for (k = m; k > 0 && found[k - 1].when < next->when; k--) {
            found[k] = found[k - 1];
        }
        found[k] = *next;
        m = ngx_min(m + 1, FETCHES_SENT);
    }
    ngx_shmtx_unlock(&pool->mutex);

    for (i = 0; i < m; i++) {
        found[i].when = ngx_time() - found[i].when;
    }
    ctx->fetched_by = found;
    ctx->fetched_n = m;
}


/*
 * After the response. Two of
 * three signals are needed: many different paths, many errors, several rule
 * hits. A verified agent may crawl widely, so its path count does not add up.
 * A hold always expires by itself.
 */
static void
tracker_update(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx, ngx_uint_t hit)
{
    u_char            addr[16];
    time_t            now = ngx_time();
    client_t         *c;
    ngx_str_t         path = r->unparsed_uri;
    ngx_uint_t        bit, signals, paths, status, newly = 0;
    tracker_conf_t   *t = conf->tracker;
    ngx_slab_pool_t  *pool;

    /* A request refused because of a hold is not new evidence. Nor is one that
     * was refused for a planted value which somebody else can have put there. If
     * the application answers those, they count like any other: the value must
     * not buy the right to probe. */
    if (t == NULL || t->zone == NULL || ctx->pass.client_held || ctx->pass.trusted
        || (ctx->lured && conf->decoy_use == USE_REFUSE) || !client_addr(r, conf, addr))
    {
        return;
    }
    pool = (ngx_slab_pool_t *) t->zone->shm.addr;
    status = r->err_status ? r->err_status : r->headers_out.status;
    /* What the client asked for: r->uri may be that of an error page by now. */
    for (bit = 0; bit < path.len && path.data[bit] != '?'; bit++) { /* void */ }
    bit = ngx_murmur_hash2(path.data, bit) % (PATH_WORDS * 64);

    ngx_shmtx_lock(&pool->mutex);
    c = client_find(t, addr, 1);
    if (c == NULL) {
        ngx_shmtx_unlock(&pool->mutex);
        return;
    }
    if (now - c->window_start >= t->window) {
        c->window_start = now;
        c->errors = c->hits = 0;
        ngx_memzero(c->paths, sizeof(c->paths));
    }
    if (!ctx->who.verified) {
        c->paths[bit / 64] |= (uint64_t) 1 << (bit % 64);
    }
    c->errors += (status >= 400);
    c->hits += (hit != 0);
    paths = count_paths(c);
    signals = (paths >= t->paths) + (c->errors >= t->errors) + (c->hits >= t->hits);
    if (signals >= 2 && c->held_until <= now) {
        c->held_until = now + t->hold;
        ((tracker_sh_t *) t->zone->data)->holds[conf->mode != MODE_ON]++;
        newly = 1;
    }
    signals = c->errors;
    hit = c->hits;
    ngx_shmtx_unlock(&pool->mutex);

    if (newly) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "tripfuse: client %s for %T s: machine-like probing, %ui paths, %ui errors, %ui rule hits in %T s",
                      conf->mode == MODE_ON ? "held" : "would be held", t->hold,
                      paths, signals, hit, t->window);
    }
}


static ngx_int_t
init_zone(ngx_shm_zone_t *zone, void *old)
{
    tracker_sh_t     *sh;
    ngx_slab_pool_t  *pool = (ngx_slab_pool_t *) zone->shm.addr;

    if (old != NULL) {
        zone->data = old;
        return NGX_OK;
    }
    if (zone->shm.exists) {
        zone->data = pool->data;
        return NGX_OK;
    }
    sh = ngx_slab_calloc(pool, sizeof(tracker_sh_t));
    if (sh == NULL) {
        return NGX_ERROR;
    }
    ngx_rbtree_init(&sh->tree, &sh->sentinel, client_insert);
    ngx_queue_init(&sh->lru);
    pool->data = sh;
    pool->log_nomem = 0;
    zone->data = sh;
    return NGX_OK;
}


/* --------------------------------------------------------------- request */

static void
ctx_cleanup(void *data)
{
    ctx_t  *ctx = data;

    tf_tx_free(ctx->pass.tx);
    ctx->pass.tx = NULL;
}


/* An internal redirect clears module contexts, but the request is the same
 * one: find the transaction again through its cleanup handler. */
static ctx_t *
find_ctx(ngx_http_request_t *r)
{
    ctx_t               *ctx;
    ngx_pool_cleanup_t  *cln;

    ctx = ngx_http_get_module_ctx(r, ngx_http_tripfuse_module);
    if (ctx == NULL && (r->internal || r->filter_finalize)) {
        for (cln = r->pool->cleanup; cln; cln = cln->next) {
            if (cln->handler == ctx_cleanup) {
                ctx = cln->data;
                ngx_http_set_ctx(r, ctx, ngx_http_tripfuse_module);
                break;
            }
        }
    }
    return ctx;
}


static ngx_int_t
engine_failed(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    metrics_t  *m = metrics(r);

    if (m) {
        (void) ngx_atomic_fetch_add(&m->errors, 1);
    }
    ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0, "tripfuse: internal error, request %s",
                  conf->fail_open ? "passed" : "refused");
    if (conf->fail_open || conf->mode == MODE_DETECT) {
        return NGX_DECLINED;
    }
    if (ctx) {
        ctx->blocked = 1;
        ctx->reason = REASON_ERROR;
    }
    return NGX_HTTP_INTERNAL_SERVER_ERROR;
}


/* Status code to finish the request with. */
static ngx_int_t
enforce(ngx_http_request_t *r, ctx_t *ctx)
{
    tf_verdict  v;

    tf_tx_verdict(ctx->pass.tx, 0, &v);
    ctx->blocked = 1;
    ctx->reason = REASON_RULE;
    if (v.rule == 0 && tf_tx_out_of_time(ctx->pass.tx) == 1) {
        ctx->reason = REASON_TIME;
    }

    if (v.action == 2) {
        return NGX_HTTP_CLOSE;
    }
    if (v.action == 3) {
        /* Sent by header_filter(): nginx clears all headers of a response that
         * is refused in a filter. */
        ctx->redirect.data = ngx_pnalloc(r->pool, v.url.len);
        if (ctx->redirect.data == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
        ngx_memcpy(ctx->redirect.data, v.url.data, v.url.len);
        ctx->redirect.len = v.url.len;
    }
    return v.status;
}


static ngx_int_t
run_phase(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx, int phase)
{
    int  rc = tf_tx_phase(ctx->pass.tx, phase);

    if (tf_tx_out_of_time(ctx->pass.tx) == 1) {
        if (!ctx->pass.late) {
            ctx->pass.late = 1;
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: inspection took longer than %M ms, request %s",
                          ctx->pass.time_limit, rc == TF_STOP ? "refused" : "passed on without the rest of it");
        }
        if (ctx->reason == NO_REASON) {
            ctx->reason = REASON_TIME;
        }
    }
    switch (rc) {
    case TF_OK:
        return NGX_DECLINED;
    case TF_STOP:
        return enforce(r, ctx);
    default:
        return engine_failed(r, conf, ctx);
    }
}


static void
body_ready(ngx_http_request_t *r)
{
    ctx_t  *ctx = ngx_http_get_module_ctx(r, ngx_http_tripfuse_module);

    ctx->pass.body_read = 1;
    if (!ctx->pass.waiting_body) {
        r->main->count--;
    } else {
        ctx->pass.waiting_body = 0;
        r->write_event_handler = ngx_http_core_run_phases;
        ngx_http_core_run_phases(r);
    }
}


/* The body as one block, at most `limit` bytes of it. With `whole` set, nothing
 * is copied from a body that is longer. */
static ngx_int_t
collect_body(ngx_http_request_t *r, size_t limit, ngx_uint_t whole, tf_str *out, int *overflow, u_char **copy)
{
    off_t         at, total = 0;
    size_t        n, want;
    ssize_t       got;
    u_char       *p;
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    ngx_memzero(out, sizeof(*out));
    *overflow = 0;
    *copy = NULL;
    if (r->request_body == NULL || r->request_body->bufs == NULL) {
        return NGX_OK;
    }
    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        total += ngx_buf_size(cl->buf);
    }
    if ((uint64_t) total > limit) {
        *overflow = 1;
        if (whole) {
            return NGX_OK;
        }
        total = limit;
    }
    want = (size_t) total;
    if (want == 0) {
        return NGX_OK;
    }

    cl = r->request_body->bufs;
    if (cl->next == NULL && ngx_buf_in_memory(cl->buf)) {
        out->data = cl->buf->pos;
        out->len = want;
        return NGX_OK;
    }

    p = ngx_palloc(r->pool, want);
    if (p == NULL) {
        return NGX_ERROR;
    }
    *copy = p;
    out->data = p;
    out->len = want;
    for ( /* void */ ; cl && want; cl = cl->next) {
        b = cl->buf;
        n = ngx_min(want, (size_t) ngx_buf_size(b));
        if (ngx_buf_in_memory(b)) {
            p = ngx_cpymem(p, b->pos, n);
            want -= n;
            continue;
        }
        if (n && !b->in_file) {
            return NGX_ERROR;
        }
        for (at = b->file_pos; n; n -= got, at += got, p += got, want -= got) {
            got = ngx_read_file(b->file, p, n, at);
            if (got <= 0) {
                return NGX_ERROR;
            }
        }
    }
    return NGX_OK;
}


static ngx_uint_t
post_quantum(ngx_str_t *g)
{
    /* nginx prints the group number when the TLS library has no name for it. */
    return ngx_strlcasestrn(g->data, g->data + g->len, (u_char *) "mlkem", 5 - 1) != NULL
           || (g->len == 6 && (ngx_strncasecmp(g->data, (u_char *) "0x11ec", 6) == 0
                               || ngx_strncasecmp(g->data, (u_char *) "0x11eb", 6) == 0
                               || ngx_strncasecmp(g->data, (u_char *) "0x11ed", 6) == 0));
}


static void
read_tls_group(ngx_http_request_t *r, ctx_t *ctx)
{
    ngx_str_t                   g = ngx_null_string;
    ngx_http_variable_value_t  *v;
    static ngx_str_t            name = ngx_string("ssl_curve");
    static ngx_uint_t           hash;

    if (hash == 0) {
        hash = ngx_hash_key(name.data, name.len);
    }
#if (NGX_HTTP_SSL)
    if (r->connection->ssl) {
        v = ngx_http_get_variable(r, &name, hash);
        if (v && !v->not_found && v->valid && v->len) {
            g.data = v->data;
            g.len = v->len;
            ctx->pqc = post_quantum(&g) ? 2 : 1;
        }
    }
#else
    (void) v;
#endif
    tf_tx_set(ctx->pass.tx, "tls_group", str(g));
    if (ctx->pqc) {
        set_number(ctx->pass.tx, "pqc", ctx->pqc - 1);
    }
}


static ctx_t *
new_ctx(ngx_http_request_t *r)
{
    ctx_t               *ctx = ngx_pcalloc(r->pool, sizeof(ctx_t));
    ngx_pool_cleanup_t  *cln = ngx_pool_cleanup_add(r->pool, 0);

    if (ctx == NULL || cln == NULL) {
        return NULL;
    }
    cln->handler = ctx_cleanup;
    cln->data = ctx;
    ctx->timed = (metrics(r) && ngx_random() % TIMED == 0);
    ngx_http_set_ctx(r, ctx, ngx_http_tripfuse_module);
    return ctx;
}


/* Rules against paths like /.env must not keep the decoy file from being read,
 * so they see / in its place. All others apply, as they do to a real file, and
 * to everything around the path. A path in disguise, such as /a/../.env, is
 * left as it is. */
static ngx_int_t
hide_path(ngx_http_request_t *r, ngx_str_t *uri, ngx_str_t *line)
{
    u_char     *p;
    size_t      before, after = r->http_protocol.len ? r->http_protocol.len + 1 : 0;
    ngx_str_t   raw = r->unparsed_uri;

    if (raw.len < r->uri.len || ngx_strncmp(raw.data, r->uri.data, r->uri.len) != 0
        || (raw.len > r->uri.len && raw.data[r->uri.len] != '?' && raw.data[r->uri.len] != '#')
        || line->len < raw.len + after)
    {
        return NGX_OK;
    }
    before = line->len - raw.len - after;
    if (ngx_memcmp(line->data + before, raw.data, raw.len) != 0) {
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, line->len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }
    uri->data = p + before;
    uri->len = 1 + raw.len - r->uri.len;
    ngx_memcpy(p, line->data, before);
    p[before] = '/';
    ngx_memcpy(p + before + 1, line->data + before + r->uri.len, line->len - before - r->uri.len);
    line->len = line->len - r->uri.len + 1;
    line->data = p;
    return NGX_OK;
}


static void
copy_var(ngx_http_request_t *r, ctx_t *ctx, const char *name, ngx_str_t *out)
{
    u_char  buf[256];
    int     n = tf_tx_get(ctx->pass.tx, name, buf, sizeof(buf));

    ngx_str_null(out);
    if (n > 0 && (out->data = ngx_pnalloc(r->pool, n)) != NULL) {
        ngx_memcpy(out->data, buf, n);
        out->len = n;
    }
}


/* A look for a variable that turned out to be of no use. */
static void
discard(ctx_t *ctx)
{
    tf_tx_free(ctx->pass.tx);
    ngx_memzero(&ctx->pass, sizeof(pass_t));
    ngx_memzero(&ctx->who, sizeof(who_t));
    ngx_str_null(&ctx->agent_claim);
}


static void
write_log(ngx_http_request_t *r, ctx_t *ctx)
{
    size_t  i, n;
    u_char  line[1400];

    metrics_t  *m = metrics(r);

    (void) tf_tx_phase(ctx->pass.tx, 5);

    for (i = 0; m && (n = tf_tx_hit(ctx->pass.tx, i)) > 0; i++) {
        count_rule(m, n);
    }
    for (i = 0; (n = tf_tx_log(ctx->pass.tx, i, line, sizeof(line))) > 0; i++) {
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: %*s", n, line);
    }
}


/* The next location has a policy of its own. */
static void
end_pass(ngx_http_request_t *r, ctx_t *ctx)
{
    uint32_t  rule = matched_rule(ctx);

    if (rule) {
        ctx->earlier = rule;
    }
    write_log(r, ctx);
    ctx->spent = tf_tx_time_spent(ctx->pass.tx);
    tf_tx_free(ctx->pass.tx);
    ngx_memzero(&ctx->pass, sizeof(pass_t));
}


/* The address was that of a proxy. What it proved, and what it was refused
 * for, says nothing about the client behind it. */
static void
forget_addr(ctx_t *ctx)
{
    ngx_memzero(&ctx->who, sizeof(who_t));
    if (ctx->reason == REASON_HELD || ctx->reason == REASON_DENIED) {
        ctx->reason = NO_REASON;
    }
}


static ngx_uint_t
same_addr(ngx_http_request_t *r, ctx_t *ctx)
{
    return ctx->who.addr.len == r->connection->addr_text.len
           && ngx_memcmp(ctx->who.addr.data, r->connection->addr_text.data, ctx->who.addr.len) == 0;
}


/* Begun for a variable, before nginx knew the location or the address, or
 * before a rewrite: whether the path is a decoy's was decided then. */
static ngx_uint_t
outdated(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    return ctx->pass.tx == NULL || ctx->pass.rules != conf->rules || ctx->pass.mode != conf->mode || !same_addr(r, ctx)
           || ctx->pass.uri.data != r->uri.data || ctx->pass.uri.len != r->uri.len;
}


static ngx_int_t
start(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    u_char               id[NGX_INT64_LEN * 2 + 2];
    tf_str               s;
    ngx_int_t            n;
    ngx_str_t            scheme, host, line = r->request_line, uri = r->unparsed_uri;
    tf_file              file;
    ngx_uint_t           i;
    ngx_list_part_t     *part;
    ngx_table_elt_t     *h;

    ctx->pass.last = &ctx->pass.held;
    ctx->pass.rules = conf->rules;
    ctx->pass.mode = conf->mode;
    ctx->who.addr = r->connection->addr_text;
    ctx->pass.uri = r->uri;

    ctx->pass.tx = tf_tx_new(conf->rules, conf->mode == MODE_DETECT ? MODE_DETECT : conf->mode);
    if (ctx->pass.tx == NULL) {
        return NGX_ERROR;
    }
    if (ctx->timed) {
        tf_tx_measure(ctx->pass.tx, 1);
    }

    if (conf->planted) {
        tf_tx_watch(ctx->pass.tx, conf->planted);
    }

    s.data = id;
    s.len = ngx_sprintf(id, "%xL-%xA", (uint64_t) ngx_current_msec, r->connection->number) - id;
    if (ngx_connection_local_sockaddr(r->connection, NULL, 0) != NGX_OK) {
        return NGX_ERROR;
    }
    tf_tx_connection(ctx->pass.tx, str(r->connection->addr_text), (uint16_t) ngx_inet_get_port(r->connection->sockaddr),
                     (uint16_t) ngx_inet_get_port(r->connection->local_sockaddr), s);
    if (conf->planted && conf->mode == MODE_ON && tf_decoys_find(conf->planted, str(r->uri), &file)
        && hide_path(r, &uri, &line) != NGX_OK)
    {
        return NGX_ERROR;
    }
    tf_tx_request_line(ctx->pass.tx, str(r->method_name), str(uri), str(r->http_protocol), str(line));
    tf_tx_signed_uri(ctx->pass.tx, str(r->unparsed_uri));

    part = &r->headers_in.headers.part;
    h = part->elts;
    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        tf_tx_request_header(ctx->pass.tx, str(h[i].key), str(h[i].value));
    }

    /* HTTP/2 and HTTP/3 carry the host in :authority, not in a header. */
    host = r->headers_in.host ? r->headers_in.host->value : r->headers_in.server;
    if (r->headers_in.host == NULL && host.len) {
        s.data = (u_char *) "Host";
        s.len = 4;
        tf_tx_request_header(ctx->pass.tx, s, str(host));
    }

    read_tls_group(r, ctx);

    if (conf->agents.len) {
        ngx_str_set(&scheme, "http");
#if (NGX_HTTP_SSL)
        if (r->connection->ssl) {
            ngx_str_set(&scheme, "https");
        }
#endif
        n = tf_tx_agent(ctx->pass.tx, str(scheme), str(host), ngx_time());
        ctx->who.verified = (n == 1);
        ctx->who.claimed = (n == 3);
        copy_var(r, ctx, "agent_id", &ctx->who.agent);
        copy_var(r, ctx, "agent_kind", &ctx->who.kind);
        copy_var(r, ctx, "agent_claim", &ctx->agent_claim);
    } else {
        /* No list here: what an earlier location found out still holds. */
        if (ctx->who.agent.len) {
            tf_tx_set(ctx->pass.tx, "agent", str(results[ctx->who.verified ? 0 : ctx->who.claimed ? 1 : 2]));
            tf_tx_set(ctx->pass.tx, "agent_id", str(ctx->who.agent));
            tf_tx_set(ctx->pass.tx, "agent_kind", str(ctx->who.kind));
        }
        if (ctx->agent_claim.len) {
            tf_tx_set(ctx->pass.tx, "agent_claim", str(ctx->agent_claim));
        }
    }

    return NGX_OK;
}


static ngx_uint_t foreign_referer(ngx_http_request_t *r);

static ngx_int_t
refuse_planted(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx, ngx_uint_t hold)
{
    if (hold && !ctx->pass.trusted) {
        tracker_hold(r, conf, "credential from a decoy file used");
    }
    if (conf->mode != MODE_ON) {
        return NGX_DECLINED;
    }
    ctx->blocked = 1;
    return NGX_HTTP_FORBIDDEN;
}


/* A planted value came back: this client has read a decoy file, or somebody made
 * it send the value. In the second case it must not be held. */
static ngx_int_t
check_planted(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    int       n, evidence = 0, deliberate;
    u_char    name[64];
    uint64_t  files[8];

    n = conf->planted ? tf_tx_planted(ctx->pass.tx, files, 8, &evidence) : 0;
    if (n <= 0) {
        return NGX_DECLINED;
    }
    if (evidence == 1 && foreign_referer(r)) {
        evidence = 0;
    }
    deliberate = (evidence == 2);
    if (conf->decoy_use == USE_WATCH && evidence && !ctx->pass.trusted) {
        /* Also for one that is known from the URL, and came again in the body. */
        tracker_watch(r, conf, ctx);
    }
    fetch_find(r, conf->tracker, ctx, files, n);
    if (ctx->pass.credential) {
        /* Reported before, but a location that only watches may have led to
         * this one, which refuses. */
        return conf->decoy_use == USE_WATCH ? NGX_DECLINED : refuse_planted(r, conf, ctx, deliberate);
    }
    ctx->pass.credential = 1;
    ctx->lured = !deliberate;
    ctx->reason = REASON_CREDENTIAL;
    set_number(ctx->pass.tx, "decoy_credential", 1);
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: credential from a decoy file used%s",
                  deliberate ? "" : ", perhaps by way of a link");
    if (deliberate) {
        ctx->decoy_key.len = tf_tx_planted_name(ctx->pass.tx, name, sizeof(name));
        ctx->decoy_key.data = ngx_pnalloc(r->pool, ctx->decoy_key.len);
        if (ctx->decoy_key.data == NULL) {
            ngx_str_null(&ctx->decoy_key);
            return engine_failed(r, conf, ctx);
        }
        ngx_memcpy(ctx->decoy_key.data, name, ctx->decoy_key.len);
    }
    if (conf->decoy_use == USE_WATCH) {
        /* The value works nowhere, so the application refuses it in its own
         * words. A page of ours would tell which of two credentials is planted. */
        return NGX_DECLINED;
    }
    return refuse_planted(r, conf, ctx, deliberate);
}


/* Answers like the static file module of nginx. */
static ngx_int_t
serve_decoy(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    tf_file                   f;
    ngx_int_t                 rc;
    ngx_http_complex_value_t  cv;

    if (!tf_decoys_find(conf->planted, str(r->uri), &f)) {
        return NGX_DECLINED;
    }
    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        ctx->blocked = 1;
        return NGX_HTTP_NOT_ALLOWED;
    }
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        ctx->blocked = 1;
        return rc;
    }
    ctx->answered = 1;
    if (r->method == NGX_HTTP_GET && tf_tx_from_elsewhere(ctx->pass.tx) == 0) {
        fetch_add(r, conf->tracker, f.id);
    }
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: decoy file sent");

    ngx_memzero(&cv, sizeof(cv));
    cv.value.data = (u_char *) f.body.data;
    cv.value.len = f.body.len;
    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = f.body.len;
    r->headers_out.last_modified_time = (time_t) f.modified;
    if (ngx_http_set_etag(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    r->allow_ranges = 1;
    return ngx_http_send_response(r, NGX_HTTP_OK, NULL, &cv);
}


/* Without TLS, browsers do not say that a link on another site sent them, except
 * here. Anybody can set it, so it only serves to be careful. */
static ngx_uint_t
foreign_referer(ngx_http_request_t *r)
{
    u_char     *p, *at, *end;
    ngx_str_t  *host = &r->headers_in.server;

    if (r->headers_in.referer == NULL) {
        return 0;
    }
    p = r->headers_in.referer->value.data;
    end = p + r->headers_in.referer->value.len;
    p = ngx_strlcasestrn(p, end, (u_char *) "://", 3 - 1);
    if (p == NULL) {
        return 1;
    }
    p += 3;
    for (at = p; at < end && *at != '/' && *at != '?' && *at != '#'; at++) {
        if (*at == '@') {
            return 1;       /* the host comes after it; browsers never send this */
        }
    }
    return (size_t) (end - p) < host->len || ngx_strncasecmp(p, host->data, host->len) != 0
           || ((size_t) (end - p) > host->len && p[host->len] != '/' && p[host->len] != ':');
}


/* An attack that seems to succeed: instead of the refusal, the client gets the
 * file that belongs to the rule. Not if a real person can be behind it, or if
 * the client expects that something was changed. */
static ngx_int_t
answer_attack(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx, ngx_int_t rc)
{
    size_t                    i;
    u_char                    name[sizeof("rule ") + NGX_INT32_LEN];
    tf_str                    s;
    tf_file                   f;
    uint32_t                  id;
    ngx_int_t                 bad;
    ngx_table_elt_t          *h;
    ngx_http_complex_value_t  cv;
    static ngx_str_t          type = ngx_string("text/plain");

    if (rc < NGX_HTTP_BAD_REQUEST || rc == NGX_HTTP_CLOSE || conf->planted == NULL || !ctx->blocked || ctx->reason != REASON_RULE
        || ctx->redirect.len || !(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD)) || ctx->pass.trusted || ctx->who.verified || ctx->pass.client_held
        || tf_tx_from_elsewhere(ctx->pass.tx) != 0 || foreign_referer(r))
    {
        return rc;
    }
    s.data = name;
    for (i = 0; /* void */ ; i++) {
        /* The rule that refuses comes last, or not at all if it does not log. */
        id = tf_tx_hit(ctx->pass.tx, i);
        s.len = ngx_sprintf(name, "rule %uD", id ? id : matched_rule(ctx)) - name;
        if (tf_decoys_find(conf->planted, s, &f)) {
            break;
        }
        if (id == 0) {
            return rc;
        }
    }

    /* A body that is not valid ends the request here, still as a refused one. */
    bad = ngx_http_discard_request_body(r);
    if (bad != NGX_OK) {
        return bad;
    }
    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return rc;
    }
    h->hash = 1;
    h->next = NULL;
    ngx_str_set(&h->key, "Cache-Control");
    ngx_str_set(&h->value, "no-store");

    ctx->blocked = 0;
    ctx->answered = 1;
    if (r->method == NGX_HTTP_GET) {
        fetch_add(r, conf->tracker, f.id);
    }
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: decoy sent in answer to an attack");

    ngx_memzero(&cv, sizeof(cv));
    cv.value.data = (u_char *) f.body.data;
    cv.value.len = f.body.len;
    return ngx_http_send_response(r, NGX_HTTP_OK, &type, &cv);
}


/* Holds and decoys belong to the location. After an internal redirect they are
 * looked at again, even if the rules are the same. */
static ngx_int_t
check_client(ngx_http_request_t *r, loc_conf_t *conf, ctx_t *ctx)
{
    tf_file      file;
    ngx_int_t    rc;
    ngx_str_t   *d;
    ngx_uint_t   i, planted;

    ctx->pass.conf = conf;
    if (conf->tracker && (ctx->counted == NULL || ctx->counted->mode != MODE_ON || conf->mode == MODE_ON)) {
        /* An error page without a tracker, or in detection mode, does not make
         * a probe disappear. */
        ctx->counted = conf;
    }
    ctx->pqc_log |= (conf->pqc == PQC_LOG);
    ctx->pass.uri = r->uri;
    ctx->pass.client_held = 0;
    ctx->pass.decoy = 0;

    tracker_check(r, conf, ctx);

    /* Also from a client that is held already: it is news who it got it from. */
    rc = check_planted(r, conf, ctx);
    if (rc != NGX_DECLINED) {
        return rc;
    }

    planted = (conf->planted && tf_decoys_find(conf->planted, str(r->uri), &file));
    ctx->pass.decoy = planted;
    ctx->pass.sending = 0;

    if (conf->decoys) {
        d = conf->decoys->elts;
        for (i = 0; i < conf->decoys->nelts; i++) {
            if (d[i].len == r->uri.len && ngx_strncmp(d[i].data, r->uri.data, d[i].len) == 0) {
                ctx->pass.decoy = 1;
                break;
            }
        }
    }
    set_number(ctx->pass.tx, "decoy", ctx->pass.decoy);

    if ((ctx->pass.client_held || ctx->pass.decoy) && !ctx->pass.credential) {
        ctx->reason = (ctx->pass.client_held && !planted) ? REASON_HELD : REASON_DECOY;
    }
    if (planted) {
        /* Not held: that would tell the client what the file is for. And one
         * that is held may read it: most scanners are held long before they
         * come to it, and what they take from it is used elsewhere. In
         * detection mode the application answers. */
        ctx->pass.sending = (conf->mode == MODE_ON);
        return NGX_DECLINED;
    }
    if (ctx->pass.decoy && !ctx->pass.client_held && !ctx->pass.trusted && tf_tx_from_elsewhere(ctx->pass.tx) == 0) {
        /* Not for an image on somebody else's page. */
        tracker_hold(r, conf, "decoy touched");
    }
    if (conf->mode == MODE_ON && (ctx->pass.client_held || ctx->pass.decoy)) {
        ctx->blocked = 1;
        /* A decoy looks like an ordinary miss. */
        return ctx->pass.client_held ? NGX_HTTP_FORBIDDEN : NGX_HTTP_NOT_FOUND;
    }
    return NGX_DECLINED;
}


static ngx_int_t
body_too_large(ngx_http_request_t *r, ctx_t *ctx)
{
    ctx->blocked = 1;
    ctx->reason = REASON_SIZE;
    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0, "tripfuse: request body is over SecRequestBodyLimit");
    return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
}


/* An address on both lists is let in, so that a blocked network can have
 * exceptions. */
static ngx_uint_t
on_lists(ngx_http_request_t *r, loc_conf_t *conf, ngx_uint_t *trusted)
{
    u_char  addr[16];

    *trusted = 0;
    if ((conf->allow == NULL && conf->deny == NULL) || !full_addr(r, addr)) {
        return 0;
    }
    *trusted = (conf->allow && tf_list_has(conf->allow, addr));
    return !*trusted && conf->deny && tf_list_has(conf->deny, addr);
}


static ngx_int_t
inspect(ngx_http_request_t *r)
{
    int                        overflow, partial;
    u_char                    *copy = NULL;
    ngx_uint_t                 fresh, moved, trusted;
    ctx_t                     *ctx;
    size_t                     limit;
    tf_str                     body;
    ngx_int_t                  rc;
    loc_conf_t                *conf;
    ngx_http_core_loc_conf_t  *clcf;

    if (r != r->main) {
        return NGX_DECLINED;
    }
    conf = ngx_http_get_module_loc_conf(r, ngx_http_tripfuse_module);
    ctx = find_ctx(r);

    if (ctx && ctx->blocked) {
        /* This is the error page of a refused request. A named location keeps
         * the original URI, arguments and body, so if it has a content handler
         * such as proxy_pass, an application would get the refused request. */
        clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);
        if (clcf->named && clcf->handler) {
            ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                          "tripfuse: refused request not passed on to location \"%V\"", &clcf->name);
            return r->err_status ? (ngx_int_t) r->err_status : NGX_HTTP_FORBIDDEN;
        }
        return NGX_DECLINED;
    }

    if (ctx && !ctx->answered && ctx->who.addr.len && !same_addr(r, ctx)) {
        /* Also where nothing is inspected: the log, the counters and the
         * tracker would say of the client what is known of its proxy. */
        forget_addr(ctx);
        ctx->pass.trusted = 0;
    }
    if (conf->mode == MODE_OFF || conf->rules == NULL || (ctx && ctx->answered)) {
        /* Off, or the error page for a part of a decoy file that does not exist. */
        if (ctx && !ctx->pass.begun && !ctx->answered) {
            discard(ctx);
        }
        return NGX_DECLINED;
    }

    if (ctx == NULL && (ctx = new_ctx(r)) == NULL) {
        return engine_failed(r, conf, NULL);
    }
    if (!ctx->pass.begun && outdated(r, conf, ctx)) {
        discard(ctx);
    }

    moved = (ctx->pass.begun && !same_addr(r, ctx));
    trusted = ctx->pass.trusted;
    if (ctx->pass.conf != conf || moved) {
        if (on_lists(r, conf, &trusted)) {
            ctx->reason = REASON_DENIED;
            if (conf->mode == MODE_ON) {
                /* Before the engine: a flood from a listed network costs little. */
                ctx->pass.trusted = 0;
                ctx->blocked = 1;
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "tripfuse: refused, client is on the deny list");
                return NGX_HTTP_FORBIDDEN;
            }
        }
    }

    if (ctx->pass.tx && (ctx->pass.rules != conf->rules || ctx->pass.mode != conf->mode || moved)) {
        end_pass(r, ctx);
    }
    if (ctx->pass.tx == NULL && start(r, conf, ctx) != NGX_OK) {
        discard(ctx);
        return engine_failed(r, conf, ctx);
    }
    fresh = !ctx->pass.begun;
    if (fresh) {
        ctx->pass.begun = 1;
        ctx->pass.time_limit = conf->time_limit;
        tf_tx_add_time(ctx->pass.tx, ctx->spent);
        tf_tx_limit_time(ctx->pass.tx, conf->time_limit);
    }
    ctx->pass.trusted = trusted;

    /* These depend on the location, and a redirect can lead to a stricter one. */
    if (ctx->pass.conf != conf || ctx->pass.uri.len != r->uri.len || ctx->pass.uri.data != r->uri.data) {
        rc = check_client(r, conf, ctx);
        if (ctx->timed) {
            tf_tx_measure(ctx->pass.tx, 0);
        }
        if (rc != NGX_DECLINED) {
            return rc;
        }
    }
    if (conf->pqc == PQC_REQUIRE && ctx->pqc != 2) {
        ctx->reason = REASON_PQC;
    }
    if (conf->mode == MODE_ON && conf->pqc == PQC_REQUIRE && ctx->pqc != 2) {
        ctx->blocked = 1;
        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "tripfuse: refused, key exchange is not post-quantum");
        return NGX_HTTP_FORBIDDEN;
    }

    if (fresh) {
        rc = run_phase(r, conf, ctx, 1);
        if (rc != NGX_DECLINED) {
            return answer_attack(r, conf, ctx, rc);
        }
    }

    if (ctx->pass.request_done) {
        return ctx->pass.sending ? serve_decoy(r, conf, ctx) : NGX_DECLINED;
    }

    limit = tf_rules_body_limit(conf->rules, &partial);

    if (!ctx->pass.body_read && tf_tx_body_access(ctx->pass.tx) == 1
        && (r->headers_in.content_length_n > 0 || r->headers_in.chunked))
    {
        if (ctx->pass.waiting_body) {
            return NGX_DONE;
        }
        /* Known too large: refuse before the upload, not after it. */
        if (r->headers_in.content_length_n > 0 && (uint64_t) r->headers_in.content_length_n > limit
            && !partial && tf_tx_blocking(ctx->pass.tx) == 1)
        {
            return body_too_large(r, ctx);
        }
        r->request_body_in_persistent_file = 0;
        rc = ngx_http_read_client_request_body(r, body_ready);
        if (rc == NGX_ERROR || rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }
        if (!ctx->pass.body_read) {
            /* The access phase does not drop the reference that reading took,
             * as it would for a content handler. Kept, it would leave the
             * connection open for good if nginx refuses the rest of the body. */
            r->main->count--;
            ctx->pass.waiting_body = 1;
            return NGX_DONE;
        }
    }

    ctx->pass.request_done = 1;
    if (ctx->pass.body_read) {
        if (collect_body(r, limit, !partial && tf_tx_blocking(ctx->pass.tx) == 1, &body, &overflow, &copy) != NGX_OK) {
            return engine_failed(r, conf, ctx);
        }
        if (overflow && !partial && tf_tx_blocking(ctx->pass.tx) == 1) {
            return body_too_large(r, ctx);
        }
    } else {
        ngx_memzero(&body, sizeof(body));
        overflow = 0;
    }
    if (overflow) {
        count_unread(r, REQUEST_REST);
    }
    tf_tx_request_body(ctx->pass.tx, body, overflow);
    if (copy) {
        ngx_pfree(r->pool, copy);
    }
    rc = check_planted(r, conf, ctx);
    if (rc == NGX_DECLINED) {
        rc = answer_attack(r, conf, ctx, run_phase(r, conf, ctx, 2));
    }
    return (rc == NGX_DECLINED && ctx->pass.sending) ? serve_decoy(r, conf, ctx) : rc;
}


/* With `satisfy any`, nginx only remembers a 401 or 403 from an access handler
 * and lets the next one, such as `allow`, overrule it. So a refusal is carried
 * out here instead of being returned. */
static ngx_int_t
access_handler(ngx_http_request_t *r)
{
    ngx_int_t  rc = inspect(r);

    if (rc == NGX_DECLINED || rc == NGX_DONE) {
        return rc;
    }
    ngx_http_finalize_request(r, rc);
    return NGX_DONE;
}


/* -------------------------------------------------------------- response */

static void
add_response_header(ctx_t *ctx, const char *name, ngx_str_t value)
{
    tf_str  n;

    n.data = (const u_char *) name;
    n.len = ngx_strlen(name);
    if (value.len) {
        tf_tx_response_header(ctx->pass.tx, n, str(value));
    }
}


static ngx_int_t
refuse_response(ngx_http_request_t *r, ngx_int_t status)
{
    if (status == NGX_HTTP_CLOSE) {
        r->keepalive = 0;
        return NGX_ERROR;
    }
    return ngx_http_filter_finalize_request(r, &ngx_http_tripfuse_module, status);
}


static ngx_int_t
header_filter(ngx_http_request_t *r)
{
    ctx_t            *ctx;
    ngx_int_t         rc;
    ngx_uint_t        i;
    loc_conf_t       *conf;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    /* 101 and early hints have no body, and hints are not the response yet. */
    if (r != r->main || (r->headers_out.status && r->headers_out.status < NGX_HTTP_OK)) {
        return next_header_filter(r);
    }
    conf = ngx_http_get_module_loc_conf(r, ngx_http_tripfuse_module);
    ctx = find_ctx(r);
    if (ctx && ctx->redirect.len && r->headers_out.location == NULL
        && r->headers_out.status >= NGX_HTTP_SPECIAL_RESPONSE && r->headers_out.status < NGX_HTTP_BAD_REQUEST)
    {
        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_ERROR;
        }
        h->hash = 1;
        h->next = NULL;
        ngx_str_set(&h->key, "Location");
        h->value = ctx->redirect;
        r->headers_out.location = h;
        ctx->redirect.len = 0;
    }
    if (ctx == NULL || ctx->pass.tx == NULL || !ctx->pass.begun || ctx->blocked || ctx->answered || ctx->pass.headers_seen || conf->rules == NULL) {
        return next_header_filter(r);
    }
    ctx->pass.headers_seen = 1;

    tf_tx_response_status(ctx->pass.tx, (int) r->headers_out.status, str(r->http_protocol));
    add_response_header(ctx, "Content-Type", r->headers_out.content_type);
    part = &r->headers_out.headers.part;
    h = part->elts;
    for (i = 0; /* void */ ; i++) {
        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }
            part = part->next;
            h = part->elts;
            i = 0;
        }
        if (h[i].hash) {
            tf_tx_response_header(ctx->pass.tx, str(h[i].key), str(h[i].value));
        }
    }

    rc = run_phase(r, conf, ctx, 3);
    if (rc != NGX_DECLINED) {
        return refuse_response(r, rc);
    }

    if (r->header_only || r->method == NGX_HTTP_HEAD
        || r->headers_out.status == NGX_HTTP_NO_CONTENT
        || r->headers_out.status == NGX_HTTP_NOT_MODIFIED
        || tf_tx_wants_response_body(ctx->pass.tx) != 1)
    {
        return next_header_filter(r);
    }
    if (r->headers_out.content_encoding && r->headers_out.content_encoding->value.len) {
        /* A compressed body from the application cannot be read here. */
        count_unread(r, RESPONSE_COMPRESSED);
        return next_header_filter(r);
    }

    /* Hold the header back until the body has been checked. */
    ctx->pass.holding = 1;
    r->main_filter_need_in_memory = 1;
    r->filter_need_in_memory = 1;
    r->allow_ranges = 0;
    return NGX_OK;
}


static ngx_int_t
hold_body(ngx_http_request_t *r, ctx_t *ctx, ngx_chain_t *in, ngx_uint_t *last)
{
    size_t        n;
    ngx_buf_t    *b;
    ngx_chain_t  *cl;

    for ( /* void */ ; in; in = in->next) {
        n = ngx_buf_in_memory(in->buf) ? (size_t) (in->buf->last - in->buf->pos) : 0;
        /* last_in_chain alone does not end the response of a main request. */
        if (in->buf->last_buf) {
            *last = 1;
        }
        /* An empty buffer that ends nothing must not be sent again: the write
         * filter refuses one that has lost its flush or sync flag. */
        if (n == 0 && !in->buf->last_buf) {
            in->buf->pos = in->buf->last;
            in->buf->file_pos = in->buf->file_last;
            continue;
        }
        cl = ngx_alloc_chain_link(r->pool);
        b = ngx_calloc_buf(r->pool);
        if (cl == NULL || b == NULL) {
            return NGX_ERROR;
        }
        if (n) {
            b->start = ngx_pnalloc(r->pool, n);
            if (b->start == NULL) {
                return NGX_ERROR;
            }
            b->pos = b->start;
            b->last = ngx_cpymem(b->start, in->buf->pos, n);
            b->end = b->last;
            b->temporary = 1;
        }
        b->last_buf = in->buf->last_buf;
        b->last_in_chain = in->buf->last_in_chain;
        in->buf->pos = in->buf->last;
        in->buf->file_pos = in->buf->file_last;

        cl->buf = b;
        cl->next = NULL;
        *ctx->pass.last = cl;
        ctx->pass.last = &cl->next;
        ctx->pass.held_size += n;
    }
    return NGX_OK;
}


static ngx_int_t
body_filter(ngx_http_request_t *r, ngx_chain_t *in)
{
    int           reject;
    ctx_t        *ctx;
    size_t        limit, n;
    u_char       *p;
    tf_str        body;
    ngx_int_t     rc;
    ngx_uint_t    last = 0;
    loc_conf_t   *conf;
    ngx_chain_t  *cl;

    ctx = (r == r->main) ? ngx_http_get_module_ctx(r, ngx_http_tripfuse_module) : NULL;
    if (ctx == NULL || !ctx->pass.holding) {
        return next_body_filter(r, in);
    }
    conf = ngx_http_get_module_loc_conf(r, ngx_http_tripfuse_module);

    if (hold_body(r, ctx, in, &last) != NGX_OK) {
        return NGX_ERROR;
    }
    limit = tf_rules_response_limit(conf->rules, &reject);
    if (!last && ctx->pass.held_size <= limit) {
        return NGX_OK;
    }
    ctx->pass.holding = 0;

    if (ctx->pass.held_size > limit && reject && tf_tx_blocking(ctx->pass.tx) == 1) {
        ctx->blocked = 1;
        ctx->pass.held = NULL;
        return refuse_response(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
    }

    body.len = ngx_min(ctx->pass.held_size, limit);
    p = ngx_palloc(r->pool, body.len + 1);
    if (p == NULL) {
        return NGX_ERROR;
    }
    body.data = p;
    for (n = body.len, cl = ctx->pass.held; cl && n; cl = cl->next) {
        size_t  k = ngx_min(n, (size_t) (cl->buf->last - cl->buf->pos));
        p = ngx_cpymem(p, cl->buf->pos, k);
        n -= k;
    }

    if (ctx->pass.held_size > limit) {
        count_unread(r, RESPONSE_REST);
    }
    tf_tx_response_body(ctx->pass.tx, body, ctx->pass.held_size > limit);
    ngx_pfree(r->pool, (void *) body.data);
    rc = run_phase(r, conf, ctx, 4);
    if (rc != NGX_DECLINED) {
        ctx->pass.held = NULL;
        return refuse_response(r, rc);
    }

    rc = next_header_filter(r);
    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }
    cl = ctx->pass.held;
    ctx->pass.held = NULL;
    return next_body_filter(r, cl);
}


/* ------------------------------------------------------------------- log */

static ngx_int_t
log_handler(ngx_http_request_t *r)
{
    ctx_t     *ctx;
    uint32_t   rule;

    if (r != r->main) {
        /* With log_subrequest. The context belongs to the request itself. */
        return NGX_OK;
    }
    ctx = find_ctx(r);
    if (ctx && ctx->blocked && (ctx->pass.tx == NULL || !ctx->pass.begun)) {
        /* On the deny list, refused before the engine. */
        count_request(r, ctx);
    }
    if (ctx == NULL || ctx->pass.tx == NULL || !ctx->pass.begun) {
        return NGX_OK;
    }
    if (!ctx->pass.headers_seen) {
        tf_tx_response_status(ctx->pass.tx, (int) (r->err_status ? r->err_status : r->headers_out.status),
                              str(r->http_protocol));
    }
    write_log(r, ctx);
    count_request(r, ctx);

    /* What counts against a client is a request the policy would refuse. */
    rule = matched_rule(ctx);
    if (rule == 0) {
        rule = ctx->earlier;
    }
    if (ctx->pqc_log && ctx->pqc == 1) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0, "tripfuse: key exchange is not post-quantum");
    }
    if (ctx->counted) {
        tracker_update(r, ctx->counted, ctx, rule != 0);
    }
    return NGX_OK;
}


/* ------------------------------------------------------------- variables */

enum { VAR_ACTION, VAR_RULE, VAR_SCORE, VAR_AGENT, VAR_KIND, VAR_CLAIM, VAR_PQC, VAR_LOG, VAR_EVENT, VAR_WATCHED, VAR_DECOY_KEY };

static ngx_str_t
action(ctx_t *ctx)
{
    return actions[action_of(ctx)];
}


static ngx_str_t
agent(ctx_t *ctx)
{
    static ngx_str_t  invalid = ngx_string("invalid"), claimed = ngx_string("claimed"), none = ngx_null_string;

    return ctx->who.verified ? ctx->who.agent : ctx->who.claimed ? claimed : ctx->who.agent.len ? invalid : none;
}


static ngx_int_t
event(ngx_http_request_t *r, ctx_t *ctx, ngx_str_t *out)
{
    size_t             n;
    u_char             buf[16384];
    ngx_str_t          uri = r->unparsed_uri;
    tf_event           e;
    ngx_uint_t         i;

    /* What follows the path can hold personal data. */
    for (i = 0; i < uri.len && uri.data[i] != '?' && uri.data[i] != '#'; i++) { /* void */ }
    uri.len = i;

    e.time.data = ngx_cached_http_log_iso8601.data;
    e.time.len = ngx_cached_http_log_iso8601.len;
    e.client = str(r->connection->addr_text);
    e.method = str(r->method_name);
    e.host = str(r->headers_in.host ? r->headers_in.host->value : r->headers_in.server);
    e.path = str(uri);
    e.action = str(action(ctx));
    e.reason = str(reasons[reason_of(ctx)]);
    e.agent = str(agent(ctx));
    e.agent_kind = str(ctx->who.kind);
    e.agent_claim = str(ctx->agent_claim);
    e.status = (int) (r->err_status ? r->err_status : r->headers_out.status);
    e.post_quantum = (int) ctx->pqc - 1;
    e.watched = ctx->who.watched;
    e.deliberate = (ctx->decoy_key.len > 0);
    e.fetched_by = ctx->fetched_by;
    e.fetched_n = ctx->fetched_n;
    e.downloads = ctx->fetched_by ? ctx->downloads : -1;

    n = tf_tx_event(ctx->pass.tx, &e, buf, sizeof(buf));
    out->data = ngx_pnalloc(r->pool, n);
    if (out->data == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(out->data, buf, n);
    out->len = n;
    return NGX_OK;
}


static ngx_int_t
variable(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data)
{
    int          n;
    ctx_t       *ctx = find_ctx(r);
    u_char      *p;
    ngx_str_t    s = ngx_null_string;
    loc_conf_t  *conf;
    tf_verdict   w;

    if (r == r->main && (ctx == NULL || (!ctx->pass.begun && !ctx->blocked))) {
        conf = ngx_http_get_module_loc_conf(r, ngx_http_tripfuse_module);
        if (ctx && outdated(r, conf, ctx)) {
            discard(ctx);
        }
        if ((ctx == NULL || ctx->pass.tx == NULL) && r->headers_out.status == 0
            && (data == VAR_AGENT || data == VAR_KIND || data == VAR_CLAIM)
            && conf->mode != MODE_OFF && conf->rules && conf->agents.len
            && (ctx || (ctx = new_ctx(r)) != NULL))
        {
            /* limit_req and the like come before inspection. */
            if (start(r, conf, ctx) != NGX_OK) {
                /* Half a request must not be inspected: inspect() starts anew. */
                discard(ctx);
            } else if (ctx->timed) {
                tf_tx_measure(ctx->pass.tx, 0);
            }
        }
    }
    if (ctx == NULL || (!ctx->blocked && (ctx->pass.tx == NULL || (!ctx->pass.begun && !same_addr(r, ctx))
                                          || (!ctx->pass.begun && data != VAR_AGENT && data != VAR_KIND && data != VAR_CLAIM))))
    {
        v->not_found = 1;
        return NGX_OK;
    }
    switch (data) {
    case VAR_ACTION:
        s = action(ctx);
        break;
    case VAR_LOG:
        s.data = (u_char *) (action(ctx).data[0] == 'p' && !ctx->who.watched ? "0" : "1");
        s.len = 1;
        break;
    case VAR_EVENT:
        if (event(r, ctx, &s) != NGX_OK) {
            return NGX_ERROR;
        }
        break;
    case VAR_RULE:
        tf_tx_verdict(ctx->pass.tx, ctx->blocked ? 0 : 1, &w);
        if (w.action == 0) {
            w.rule = ctx->earlier;
        }
        if (w.rule) {
            p = ngx_pnalloc(r->pool, NGX_INT32_LEN);
            if (p == NULL) {
                return NGX_ERROR;
            }
            s.data = p;
            s.len = ngx_sprintf(p, "%uD", w.rule) - p;
        }
        break;
    case VAR_SCORE:
        p = ngx_pnalloc(r->pool, 32);
        if (p == NULL) {
            return NGX_ERROR;
        }
        n = tf_tx_get(ctx->pass.tx, "blocking_inbound_anomaly_score", p, 32);
        s.data = p;
        s.len = (n > 0) ? n : 0;
        break;
    case VAR_AGENT:
        s = agent(ctx);
        break;
    case VAR_KIND:
        s = ctx->who.kind;
        break;
    case VAR_CLAIM:
        s = ctx->agent_claim;
        break;
    case VAR_WATCHED:
        s.data = (u_char *) "1";
        s.len = ctx->who.watched;
        break;
    case VAR_DECOY_KEY:
        s = ctx->decoy_key;
        break;
    case VAR_PQC:
        if (ctx->pqc) {
            s.data = (u_char *) (ctx->pqc == 2 ? "1" : "0");
            s.len = 1;
        }
        break;
    }
    if (s.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }
    v->data = s.data;
    v->len = s.len;
    v->valid = 1;
    v->no_cacheable = 1;
    v->not_found = 0;
    return NGX_OK;
}


static ngx_int_t
add_variables(ngx_conf_t *cf)
{
    ngx_uint_t                 i;
    ngx_http_variable_t       *var;
    static struct { ngx_str_t name; uintptr_t id; }  vars[] = {
        { ngx_string("tripfuse_action"), VAR_ACTION },
        { ngx_string("tripfuse_rule"), VAR_RULE },
        { ngx_string("tripfuse_score"), VAR_SCORE },
        { ngx_string("tripfuse_agent"), VAR_AGENT },
        { ngx_string("tripfuse_agent_kind"), VAR_KIND },
        { ngx_string("tripfuse_agent_claim"), VAR_CLAIM },
        { ngx_string("tripfuse_pqc"), VAR_PQC },
        { ngx_string("tripfuse_log"), VAR_LOG },
        { ngx_string("tripfuse_event"), VAR_EVENT },
        { ngx_string("tripfuse_watched"), VAR_WATCHED },
        { ngx_string("tripfuse_decoy_key"), VAR_DECOY_KEY },
    };

    for (i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
        var = ngx_http_add_variable(cf, &vars[i].name, NGX_HTTP_VAR_NOCACHEABLE);
        if (var == NULL) {
            return NGX_ERROR;
        }
        var->get_handler = variable;
        var->data = vars[i].id;
    }
    return NGX_OK;
}


/* --------------------------------------------------------- configuration */

static void *
create_conf(ngx_conf_t *cf)
{
    loc_conf_t  *c = ngx_pcalloc(cf->pool, sizeof(loc_conf_t));

    if (c == NULL) {
        return NULL;
    }
    c->mode = NGX_CONF_UNSET_UINT;
    c->pqc = NGX_CONF_UNSET_UINT;
    c->decoy_use = NGX_CONF_UNSET_UINT;
    c->fail_open = NGX_CONF_UNSET;
    c->time_limit = NGX_CONF_UNSET_MSEC;
    c->decoys = NGX_CONF_UNSET_PTR;
    c->tracker = NGX_CONF_UNSET_PTR;
    c->allow = NGX_CONF_UNSET_PTR;
    c->deny = NGX_CONF_UNSET_PTR;
    return c;
}


static void
rules_cleanup(void *data)
{
    tf_rules_free(data);
}


static void
decoys_cleanup(void *data)
{
    tf_decoys_free(data);
}


/* Once all directives are known: the secret may stand after the files. */
static char *
plant(ngx_conf_t *cf, loc_conf_t *c)
{
    char                 err[1024];
    ngx_uint_t           i;
    ngx_keyval_t        *f;
    ngx_pool_cleanup_t  *cln;

    if (c->planted || c->decoy_files == NULL) {
        return NGX_CONF_OK;
    }
    if (c->decoy_secret.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "tripfuse_decoy_file and tripfuse_decoy_answer need tripfuse_decoy_secret");
        return NGX_CONF_ERROR;
    }
    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL || ngx_conf_full_name(cf->cycle, &c->decoy_secret, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }
    c->planted = tf_decoys_new((char *) c->decoy_secret.data, err, sizeof(err));
    cln->handler = decoys_cleanup;
    cln->data = c->planted;
    f = c->decoy_files->elts;
    for (i = 0; i < c->decoy_files->nelts && c->planted; i++) {
        if (tf_decoys_add(c->planted, (char *) f[i].key.data, (char *) f[i].value.data, err, sizeof(err)) != TF_OK) {
            break;
        }
    }
    if (c->planted == NULL || i < c->decoy_files->nelts) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "tripfuse: %s", err);
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}


static char *
compile(ngx_conf_t *cf, loc_conf_t *c)
{
    int                  rc;
    char                 err[1024];
    size_t               i;
    source_t            *s;
    ngx_pool_cleanup_t  *cln;

    if (c->rules || c->sources == NULL) {
        return NGX_CONF_OK;
    }
    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NGX_CONF_ERROR;
    }
    c->rules = tf_rules_new();
    if (c->rules == NULL) {
        return NGX_CONF_ERROR;
    }
    cln->handler = rules_cleanup;
    cln->data = c->rules;

    s = c->sources->elts;
    rc = TF_OK;
    for (i = 0; i < c->sources->nelts && rc == TF_OK; i++) {
        rc = s[i].is_file ? tf_rules_add_file(c->rules, (char *) s[i].value.data, err, sizeof(err))
                          : tf_rules_add_text(c->rules, str(s[i].value), err, sizeof(err));
    }
    if (rc == TF_OK && c->agents.len) {
        rc = tf_rules_agents(c->rules, (char *) c->agents.data, err, sizeof(err));
    }
    if (rc == TF_OK) {
        rc = tf_rules_finish(c->rules, err, sizeof(err));
    }
    if (rc != TF_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "tripfuse: %s", err);
        return NGX_CONF_ERROR;
    }
    for (i = 0; tf_rules_warning(c->rules, i, err, sizeof(err)); i++) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0, "tripfuse: %s", err);
    }
    ngx_conf_log_error(NGX_LOG_NOTICE, cf, 0, "tripfuse: %uz rules loaded", tf_rules_count(c->rules));
    return NGX_CONF_OK;
}


static char *
merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    source_t     *s;
    loc_conf_t   *prev = parent;
    loc_conf_t   *conf = child;
    ngx_uint_t    i, own_agents = conf->agents.len;
    ngx_array_t  *all;
    ngx_str_t    *d;
    tf_file       file;
    main_conf_t  *mcf;

    ngx_conf_merge_uint_value(conf->mode, prev->mode, MODE_OFF);
    ngx_conf_merge_uint_value(conf->pqc, prev->pqc, PQC_OFF);
    ngx_conf_merge_uint_value(conf->decoy_use, prev->decoy_use, USE_REFUSE);
    ngx_conf_merge_value(conf->fail_open, prev->fail_open, 0);
    ngx_conf_merge_msec_value(conf->time_limit, prev->time_limit, 250);
    ngx_conf_merge_ptr_value(conf->decoys, prev->decoys, NULL);
    ngx_conf_merge_ptr_value(conf->tracker, prev->tracker, NULL);
    ngx_conf_merge_ptr_value(conf->allow, prev->allow, NULL);
    ngx_conf_merge_ptr_value(conf->deny, prev->deny, NULL);
    ngx_conf_merge_str_value(conf->agents, prev->agents, "");

    if (conf->decoy_files == NULL && conf->decoy_secret.data == NULL) {
        if (plant(cf, prev) != NGX_CONF_OK) {
            return NGX_CONF_ERROR;
        }
        conf->planted = prev->planted;
    }
    if (conf->decoy_files == NULL) {
        conf->decoy_files = prev->decoy_files;
    }
    ngx_conf_merge_str_value(conf->decoy_secret, prev->decoy_secret, "");
    if (plant(cf, conf) != NGX_CONF_OK) {
        return NGX_CONF_ERROR;
    }
    if (conf->decoys && conf->planted) {
        d = conf->decoys->elts;
        for (i = 0; i < conf->decoys->nelts; i++) {
            if (tf_decoys_find(conf->planted, str(d[i]), &file)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "\"%V\" is in tripfuse_decoy and tripfuse_decoy_file", &d[i]);
                return NGX_CONF_ERROR;
            }
        }
    }

    if (conf->sources == NULL && !own_agents) {
        /* Same rules as the enclosing block: share the compiled set. */
        if (compile(cf, prev) != NGX_CONF_OK) {
            return NGX_CONF_ERROR;
        }
        conf->sources = prev->sources;
        conf->rules = prev->rules;

    } else if (conf->sources == NULL) {
        conf->sources = prev->sources;

    } else if (prev->sources) {
        /* Rules add up: the enclosing block's first, then this block's. */
        all = ngx_array_create(cf->pool, prev->sources->nelts + conf->sources->nelts, sizeof(source_t));
        if (all == NULL) {
            return NGX_CONF_ERROR;
        }
        s = ngx_array_push_n(all, prev->sources->nelts);
        ngx_memcpy(s, prev->sources->elts, prev->sources->nelts * sizeof(source_t));
        s = ngx_array_push_n(all, conf->sources->nelts);
        ngx_memcpy(s, conf->sources->elts, conf->sources->nelts * sizeof(source_t));
        conf->sources = all;
    }

    if (conf->mode != MODE_OFF && conf->sources == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "tripfuse is enabled but no rules are given");
        return NGX_CONF_ERROR;
    }
    if (compile(cf, conf) != NGX_CONF_OK) {
        return NGX_CONF_ERROR;
    }
    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_tripfuse_module);
    if (conf->mode != MODE_OFF && conf->planted && !tf_rules_body_access(conf->rules) && !mcf->body_warned) {
        mcf->body_warned = 1;
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0, "tripfuse: without \"SecRequestBodyAccess On\" in the rules, "
                           "a planted credential is not noticed in a login form");
    }
    return NGX_CONF_OK;
}


static char *
set_source(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    source_t    *s;
    ngx_str_t   *value = cf->args->elts;
    loc_conf_t  *c = conf;

    if (c->sources == NULL) {
        c->sources = ngx_array_create(cf->pool, 2, sizeof(source_t));
        if (c->sources == NULL) {
            return NGX_CONF_ERROR;
        }
    }
    s = ngx_array_push(c->sources);
    if (s == NULL) {
        return NGX_CONF_ERROR;
    }
    s->is_file = (cmd->post != NULL);
    s->value = value[1];
    if (s->is_file && ngx_conf_full_name(cf->cycle, &s->value, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}


static char *
set_agents(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t   *value = cf->args->elts;
    loc_conf_t  *c = conf;

    if (c->agents.len) {
        return "is duplicate";
    }
    c->agents = value[1];
    return ngx_conf_full_name(cf->cycle, &c->agents, 1) == NGX_OK ? NGX_CONF_OK : NGX_CONF_ERROR;
}


static void
list_cleanup(void *data)
{
    tf_list_free(data);
}


/* Networks, files of networks, or `off` for none. */
static char *
set_list(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    char                 err[1024];
    tf_list            **list = (tf_list **) ((char *) conf + cmd->offset);
    ngx_str_t           *value = cf->args->elts, path;
    ngx_uint_t           i;
    ngx_pool_cleanup_t  *cln;

    if (cf->args->nelts == 2 && ngx_strcmp(value[1].data, "off") == 0) {
        if (*list != NGX_CONF_UNSET_PTR) {
            return "is duplicate";
        }
        *list = NULL;
        return NGX_CONF_OK;
    }
    if (*list == NULL) {
        return "is off already";
    }
    if (*list == NGX_CONF_UNSET_PTR) {
        cln = ngx_pool_cleanup_add(cf->pool, 0);
        if (cln == NULL) {
            return NGX_CONF_ERROR;
        }
        *list = tf_list_new();
        cln->handler = list_cleanup;
        cln->data = *list;
    }
    for (i = 1; i < cf->args->nelts; i++) {
        if (tf_list_add(*list, (char *) value[i].data, 0, err, sizeof(err)) == TF_OK) {
            continue;
        }
        /* Not a network, so it has to be a file. */
        path = value[i];
        if (ngx_conf_full_name(cf->cycle, &path, 1) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
        if (tf_list_add(*list, (char *) path.data, 1, err, sizeof(err)) != TF_OK) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "tripfuse: %s", err);
            return NGX_CONF_ERROR;
        }
    }
    return NGX_CONF_OK;
}


static char *
set_decoy(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t   *value = cf->args->elts, *d;
    ngx_uint_t   i;
    loc_conf_t  *c = conf;

    if (c->decoys == NGX_CONF_UNSET_PTR) {
        c->decoys = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (c->decoys == NULL) {
            return NGX_CONF_ERROR;
        }
    }
    for (i = 1; i < cf->args->nelts; i++) {
        if (value[i].len < 2 || value[i].data[0] != '/') {
            return "needs paths that start with /";
        }
        d = ngx_array_push(c->decoys);
        if (d == NULL) {
            return NGX_CONF_ERROR;
        }
        *d = value[i];
    }
    return NGX_CONF_OK;
}


static char *
add_decoy_file(ngx_conf_t *cf, loc_conf_t *c, ngx_str_t *key, ngx_str_t *file)
{
    ngx_keyval_t  *f;

    if (c->decoy_files == NULL) {
        c->decoy_files = ngx_array_create(cf->pool, 4, sizeof(ngx_keyval_t));
        if (c->decoy_files == NULL) {
            return NGX_CONF_ERROR;
        }
    }
    f = ngx_array_push(c->decoy_files);
    if (f == NULL) {
        return NGX_CONF_ERROR;
    }
    f->key = *key;
    f->value = *file;
    return ngx_conf_full_name(cf->cycle, &f->value, 1) == NGX_OK ? NGX_CONF_OK : NGX_CONF_ERROR;
}


static char *
set_decoy_file(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_str_t  *value = cf->args->elts;

    if (value[1].len < 2 || value[1].data[0] != '/') {
        return "needs a path that starts with /";
    }
    return add_decoy_file(cf, conf, &value[1], &value[2]);
}


/* Kept with the files, under a name that no path can have. */
static char *
set_decoy_answer(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_int_t   id;
    ngx_str_t   key, *value = cf->args->elts;

    id = ngx_atoi(value[1].data, value[1].len);
    if (id < 1 || id > NGX_MAX_INT32_VALUE) {
        return "needs the number of a rule";
    }
    key.data = ngx_pcalloc(cf->pool, sizeof("rule ") + NGX_INT_T_LEN);
    if (key.data == NULL) {
        return NGX_CONF_ERROR;
    }
    key.len = ngx_sprintf(key.data, "rule %i", id) - key.data;
    return add_decoy_file(cf, conf, &key, &value[2]);
}


static char *
set_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_char          *p;
    ssize_t          size;
    ngx_str_t       *value = cf->args->elts, name, s;
    ngx_shm_zone_t  *zone;

    p = (u_char *) ngx_strchr(value[1].data, ':');
    if (p == NULL) {
        return "needs name:size";
    }
    name.data = value[1].data;
    name.len = p - name.data;
    s.data = p + 1;
    s.len = value[1].data + value[1].len - s.data;
    size = ngx_parse_size(&s);
    if (size < (ssize_t) (8 * ngx_pagesize)) {
        return "has an invalid or too small size";
    }
    zone = ngx_shared_memory_add(cf, &name, size, &ngx_http_tripfuse_module);
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }
    if (zone->init) {
        return "is duplicate";
    }
    zone->init = init_zone;
    zone->data = NULL;
    return NGX_CONF_OK;
}


static char *
set_tracker(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_int_t        n;
    ngx_str_t       *value = cf->args->elts, s;
    ngx_uint_t       i;
    loc_conf_t      *c = conf;
    tracker_conf_t  *t;

    if (c->tracker != NGX_CONF_UNSET_PTR) {
        return "is duplicate";
    }
    if (cf->args->nelts == 2 && ngx_strcmp(value[1].data, "off") == 0) {
        c->tracker = NULL;
        return NGX_CONF_OK;
    }
    t = ngx_pcalloc(cf->pool, sizeof(tracker_conf_t));
    if (t == NULL) {
        return NGX_CONF_ERROR;
    }
    t->paths = 60;
    t->errors = 30;
    t->hits = 5;
    t->window = 60;
    t->hold = 600;

    for (i = 1; i < cf->args->nelts; i++) {
        s = value[i];
#define OPTION(text)  (s.len > sizeof(text) - 1 && ngx_strncmp(s.data, text, sizeof(text) - 1) == 0 \
                       && (s.data += sizeof(text) - 1, s.len -= sizeof(text) - 1, 1))
        if (OPTION("zone=")) {
            t->zone = ngx_shared_memory_add(cf, &s, 0, &ngx_http_tripfuse_module);
            if (t->zone == NULL) {
                return NGX_CONF_ERROR;
            }
            continue;
        }
        if (OPTION("window=")) {
            t->window = ngx_parse_time(&s, 1);
            if (t->window <= 0) {
                return "has an invalid window";
            }
            continue;
        }
        if (OPTION("hold=")) {
            t->hold = ngx_parse_time(&s, 1);
            if (t->hold <= 0 || t->hold > 86400) {
                return "has an invalid hold (1s to 24h)";
            }
            continue;
        }
        if (OPTION("paths=")) {
            n = ngx_atoi(s.data, s.len);
            if (n < 2 || n > 200) {
                return "has an invalid paths value (2 to 200)";
            }
            t->paths = n;
            continue;
        }
        if (OPTION("errors=")) {
            n = ngx_atoi(s.data, s.len);
            if (n < 1) {
                return "has an invalid errors value";
            }
            t->errors = n;
            continue;
        }
        if (OPTION("hits=")) {
            n = ngx_atoi(s.data, s.len);
            if (n < 1) {
                return "has an invalid hits value";
            }
            t->hits = n;
            continue;
        }
        return "has an unknown parameter";
    }
    if (t->zone == NULL) {
        return "needs zone=name";
    }
    c->tracker = t;
    return NGX_CONF_OK;
}


static ngx_int_t
init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_ACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = access_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }
    *h = log_handler;

    next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = header_filter;
    next_body_filter = ngx_http_top_body_filter;
    ngx_http_top_body_filter = body_filter;
    return NGX_OK;
}


static ngx_int_t
metrics_init(ngx_shm_zone_t *zone, void *old)
{
    ngx_slab_pool_t  *pool = (ngx_slab_pool_t *) zone->shm.addr;

    zone->data = old ? old : zone->shm.exists ? pool->data : ngx_slab_calloc(pool, sizeof(metrics_t));
    pool->data = zone->data;
    return zone->data ? NGX_OK : NGX_ERROR;
}


/* In the text format of Prometheus. */
static ngx_int_t
metrics_handler(ngx_http_request_t *r)
{
    u_char           *p, *last;
    size_t            size = 8192;
    uint64_t          us;
    ngx_int_t         rc;
    metrics_t        *m = metrics(r);
    ngx_uint_t        i, a, sum, used = 0, zones = 0;
    ngx_shm_zone_t   *z;
    tracker_sh_t     *sh;
    ngx_list_part_t  *part;
    ngx_http_complex_value_t  cv;
    static ngx_str_t  type = ngx_string("text/plain; version=0.0.4");
    static const char *const  names[] = { "clients gauge", "evicted_total counter", "holds_total counter" };
    static const char *const  unread[] = { "request_rest", "response_rest", "response_compressed" };

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }
    rc = ngx_http_discard_request_body(r);
    if (rc != NGX_OK) {
        return rc;
    }

    for (i = 0; i < RULES; i++) {
        used += (m->rules[i].id != 0);
    }
    size += used * (sizeof("tripfuse_rule_hits_total{rule=\"\"} \n") + 2 * NGX_INT_T_LEN);
    part = (ngx_list_part_t *) &ngx_cycle->shared_memory.part;
    for ( ; part; part = part->next) {
        z = part->elts;
        for (i = 0; i < part->nelts; i++) {
            if (z[i].tag == &ngx_http_tripfuse_module) {
                zones++;
                size += 5 * (sizeof("tripfuse_tracker_holds_total{zone=\"\",mode=\"detect\"} \n") + NGX_INT_T_LEN + z[i].shm.name.len);
            }
        }
    }
    p = ngx_pnalloc(r->pool, size);
    if (p == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    cv.value.data = p;
    last = p + size;

    p = ngx_slprintf(p, last, "# HELP tripfuse_requests_total Requests by what was done and why.\n# TYPE tripfuse_requests_total counter\n");
    for (a = 0; a < ACTIONS; a++) {
        for (i = 0; i < REASONS; i++) {
            /* Those that can occur are there from the start, or the first one would not show as a change. */
            if (m->requests[a][i] || (a == PASSED ? i == NO_REASON : a == ANSWERED ? (i == REASON_DECOY || i == REASON_RULE) : i != NO_REASON)) {
                p = ngx_slprintf(p, last, "tripfuse_requests_total{action=\"%V\",reason=\"%V\"} %uA\n",
                                 &actions[a], &reasons[i], m->requests[a][i]);
            }
        }
    }

    p = ngx_slprintf(p, last, "# HELP tripfuse_inspection_seconds Processor time for one request, of one request in 16.\n# TYPE tripfuse_inspection_seconds histogram\n");
    for (sum = 0, i = 0; i < RANGES; i++) {
        sum += m->took[i];
        p = ngx_slprintf(p, last, "tripfuse_inspection_seconds_bucket{le=\"0.%06ui\"} %ui\n", ranges[i], sum);
    }
    sum += m->took[RANGES];
    us = m->took_sum;
    p = ngx_slprintf(p, last, "tripfuse_inspection_seconds_bucket{le=\"+Inf\"} %ui\ntripfuse_inspection_seconds_sum %uL.%06uL\n"
                     "tripfuse_inspection_seconds_count %ui\n", sum, us / 1000000, us % 1000000, sum);

    p = ngx_slprintf(p, last, "# HELP tripfuse_engine_errors_total Failures of the engine itself.\n# TYPE tripfuse_engine_errors_total counter\n"
                     "tripfuse_engine_errors_total %uA\n", m->errors);

    p = ngx_slprintf(p, last, "# HELP tripfuse_agents_total Requests from agents that proved, claimed or faked who they are.\n# TYPE tripfuse_agents_total counter\n");
    for (i = 0; i < 3; i++) {
        p = ngx_slprintf(p, last, "tripfuse_agents_total{result=\"%V\"} %uA\n", &results[i], m->agents[i]);
    }
    p = ngx_slprintf(p, last, "# HELP tripfuse_not_inspected_total Bodies that passed unread, or only in part.\n# TYPE tripfuse_not_inspected_total counter\n");
    for (i = 0; i < UNREADS; i++) {
        p = ngx_slprintf(p, last, "tripfuse_not_inspected_total{what=\"%s\"} %uA\n", unread[i], m->unread[i]);
    }

    p = ngx_slprintf(p, last, "# HELP tripfuse_rule_hits_total Matches of rules that log.\n# TYPE tripfuse_rule_hits_total counter\n");
    for (i = 0; i < RULES && used; i++) {
        if (m->rules[i].id) {
            used--;    /* more may have come since */
            p = ngx_slprintf(p, last, "tripfuse_rule_hits_total{rule=\"%uA\"} %uA\n", m->rules[i].id, m->rules[i].hits);
        }
    }
    if (m->other_rules) {
        p = ngx_slprintf(p, last, "tripfuse_rule_hits_total{rule=\"other\"} %uA\n", m->other_rules);
    }

    for (a = 0; zones && a < 3; a++) {
        p = ngx_slprintf(p, last, "# TYPE tripfuse_tracker_%s\n", names[a]);
        for (part = (ngx_list_part_t *) &ngx_cycle->shared_memory.part; part; part = part->next) {
            z = part->elts;
            for (i = 0; i < part->nelts; i++) {
                if (z[i].tag != &ngx_http_tripfuse_module) {
                    continue;
                }
                sh = z[i].data;
                if (a == 0) {
                    p = ngx_slprintf(p, last, "tripfuse_tracker_clients{zone=\"%V\"} %ui\n", &z[i].shm.name, sh->clients);
                } else if (a == 1) {
                    p = ngx_slprintf(p, last, "tripfuse_tracker_evicted_total{zone=\"%V\",held=\"no\"} %ui\n"
                                     "tripfuse_tracker_evicted_total{zone=\"%V\",held=\"yes\"} %ui\n",
                                     &z[i].shm.name, sh->evicted[0], &z[i].shm.name, sh->evicted[1]);
                } else {
                    p = ngx_slprintf(p, last, "tripfuse_tracker_holds_total{zone=\"%V\",mode=\"on\"} %ui\n"
                                     "tripfuse_tracker_holds_total{zone=\"%V\",mode=\"detect\"} %ui\n",
                                     &z[i].shm.name, sh->holds[0], &z[i].shm.name, sh->holds[1]);
                }
            }
        }
    }

    cv.value.len = p - cv.value.data;
    ngx_memzero(&cv.lengths, sizeof(cv) - offsetof(ngx_http_complex_value_t, lengths));
    return ngx_http_send_response(r, NGX_HTTP_OK, &type, &cv);
}


static void *
create_main_conf(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(main_conf_t));
}


static char *
set_metrics(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    static ngx_str_t           name = ngx_string("tripfuse_metrics");
    static ngx_uint_t          tag;    /* not a tracker zone, whatever its name */
    main_conf_t               *mcf = conf;
    ngx_http_core_loc_conf_t  *clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

    clcf->handler = metrics_handler;
    if (mcf->metrics == NULL) {
        mcf->metrics = ngx_shared_memory_add(cf, &name, ngx_align(sizeof(metrics_t), ngx_pagesize) + 8 * ngx_pagesize, &tag);
        if (mcf->metrics == NULL) {
            return NGX_CONF_ERROR;
        }
        mcf->metrics->init = metrics_init;
    }
    return NGX_CONF_OK;
}
