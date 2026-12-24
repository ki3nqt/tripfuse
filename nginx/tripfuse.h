/* C interface of the tripfuse engine. Implemented in engine/src/ffi.rs. */
#ifndef TRIPFUSE_H
#define TRIPFUSE_H

#include <stddef.h>
#include <stdint.h>

#define TF_OK     0
#define TF_STOP   1
#define TF_ERROR -1

typedef struct tf_rules tf_rules;
typedef struct tf_tx tf_tx;
typedef struct tf_list tf_list;
typedef struct tf_decoys tf_decoys;

typedef struct {
    const unsigned char *data;
    size_t               len;
} tf_str;

typedef struct {
    int      action;   /* 0 none, 1 deny, 2 drop, 3 redirect */
    int      status;
    uint32_t rule;
    tf_str   url;
} tf_verdict;

typedef struct {
    unsigned char  addr[16];
    uint64_t       file;
    int64_t        when;
} tf_fetch;

typedef struct {
    tf_str  time, client, method, host, path, action, reason, agent, agent_kind, agent_claim;
    int     status;
    int     post_quantum;   /* 1 yes, 0 no, -1 unknown */
    int     watched;
    int     deliberate;     /* use of a planted value */
    const tf_fetch *fetched_by;  /* `when` in seconds before now */
    size_t  fetched_n;
    int64_t downloads;      /* of the files that hold the planted values, -1 unknown */
} tf_event;

typedef struct {
    tf_str    body;
    uint64_t  id;
    int64_t   modified;
} tf_file;

tf_rules *tf_rules_new(void);
void      tf_rules_free(tf_rules *r);
int       tf_rules_add_file(tf_rules *r, const char *path, char *err, size_t len);
int       tf_rules_add_text(tf_rules *r, tf_str text, char *err, size_t len);
int       tf_rules_agents(tf_rules *r, const char *path, char *err, size_t len);
int       tf_rules_finish(tf_rules *r, char *err, size_t len);
size_t    tf_rules_count(const tf_rules *r);
int       tf_rules_warning(const tf_rules *r, size_t i, char *buf, size_t len);
size_t    tf_rules_body_limit(const tf_rules *r, int *partial);
int       tf_rules_body_access(const tf_rules *r);
size_t    tf_rules_response_limit(const tf_rules *r, int *reject);

tf_tx *tf_tx_new(const tf_rules *r, int mode);
void   tf_tx_free(tf_tx *t);
int    tf_tx_connection(tf_tx *t, tf_str remote, uint16_t remote_port, uint16_t server_port, tf_str unique_id);
int    tf_tx_request_line(tf_tx *t, tf_str method, tf_str uri, tf_str protocol, tf_str line);
int    tf_tx_request_header(tf_tx *t, tf_str name, tf_str value);
int    tf_tx_set(tf_tx *t, const char *name, tf_str value);
int    tf_tx_get(tf_tx *t, const char *name, unsigned char *buf, size_t len);
int    tf_tx_agent(tf_tx *t, tf_str scheme, tf_str authority, int64_t now);
int    tf_tx_body_access(tf_tx *t);
int    tf_tx_request_body(tf_tx *t, tf_str data, int overflow);
int    tf_tx_response_status(tf_tx *t, int status, tf_str protocol);
int    tf_tx_response_header(tf_tx *t, tf_str name, tf_str value);
int    tf_tx_wants_response_body(tf_tx *t);
int    tf_tx_response_body(tf_tx *t, tf_str data, int overflow);
int    tf_tx_phase(tf_tx *t, int phase);
int    tf_tx_blocking(tf_tx *t);
int    tf_tx_signed_uri(tf_tx *t, tf_str uri);
int    tf_tx_limit_time(tf_tx *t, uint64_t ms);
int    tf_tx_measure(tf_tx *t, int on);
uint64_t tf_tx_time_spent(tf_tx *t);
int    tf_tx_add_time(tf_tx *t, uint64_t nanoseconds);
int    tf_tx_out_of_time(tf_tx *t);
void   tf_tx_verdict(const tf_tx *t, int would, tf_verdict *out);
uint32_t tf_tx_hit(const tf_tx *t, size_t i);
size_t tf_tx_log(const tf_tx *t, size_t i, unsigned char *buf, size_t len);
size_t tf_tx_event(const tf_tx *t, const tf_event *e, unsigned char *buf, size_t len);

tf_list *tf_list_new(void);
void     tf_list_free(tf_list *l);
int      tf_list_add(tf_list *l, const char *value, int is_file, char *err, size_t len);
int      tf_list_has(const tf_list *l, const unsigned char *addr);

tf_decoys *tf_decoys_new(const char *secrets, char *err, size_t len);
void       tf_decoys_free(tf_decoys *d);
int        tf_decoys_add(tf_decoys *d, const char *path, const char *file, char *err, size_t len);
int        tf_decoys_find(const tf_decoys *d, tf_str path, tf_file *out);
int        tf_tx_watch(tf_tx *t, const tf_decoys *d);
int        tf_tx_planted(tf_tx *t, uint64_t *files, size_t max, int *evidence);
size_t     tf_tx_planted_name(tf_tx *t, unsigned char *buf, size_t len);
int        tf_tx_from_elsewhere(tf_tx *t);

#endif
