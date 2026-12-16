#ifndef RW_BOARD_H
#define RW_BOARD_H

#include <stddef.h>

#define RW_BOARD_MAX_PORTS 8

typedef struct {
    char id[16];
    char name[64];
    char model[64];
    char serial[32];
    char arch[16];
    char storage[128];
    int port_count;
    struct {
        char logical[16];
        char osname[16];
    } ports[RW_BOARD_MAX_PORTS];
} rw_board;

extern rw_board g_board;

void board_detect(void);
const char *rw_root(void);
void rw_path(const char *rel, char *out, size_t n);
const char *board_if_osname(const char *logical);
const char *board_if_default_name(int index);
int board_if_index_by_osname(const char *osname);
const char *board_config_path(void);

#endif
