#ifndef RW_CLI_H
#define RW_CLI_H

#include <stddef.h>

typedef struct cli_term cli_term_t;

int cli_run(const char *user);
int cli_login(char *user, unsigned int userlen);
int cli_exec_line(const char *line);
/* Runs a command line with stdout discarded (background/scheduled events). */
int cli_exec_line_quiet(const char *line);
/* Serializes stdout capture and command execution across web threads. The
 * lock is recursive per thread, so cli_exec_line()/cli_term_feed() may be
 * called while it is held. */
void cli_io_lock(void);
void cli_io_unlock(void);

cli_term_t *cli_term_create(const char *user, int ansi, int capture_stdout);
void cli_term_destroy(cli_term_t *t);
int cli_term_open(cli_term_t *t, char **out, size_t *out_len);
int cli_term_feed(cli_term_t *t, const char *in, size_t in_len,
                  char **out, size_t *out_len, int *did_exec);
int cli_term_is_closed(const cli_term_t *t);

void cli_replay_begin(void);
void cli_replay_end(void);
int cli_replay_line(const char *line);

#endif
