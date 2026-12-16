#ifndef RW_CLI_H
#define RW_CLI_H

int cli_run(const char *user);
int cli_login(char *user, unsigned int userlen);
int cli_exec_line(const char *line);

void cli_replay_begin(void);
void cli_replay_end(void);
int cli_replay_line(const char *line);

#endif
