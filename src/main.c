#define _GNU_SOURCE
#include "board.h"
#include "cli.h"
#include "config.h"
#include "license.h"
#include "net.h"
#include "services.h"
#include "update.h"
#include "util.h"
#include "web.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

static void ensure_dir(const char *path)
{
    rw_mkdir_p(path, 0755);
}

static void ensure_node(const char *path, int major, int minor)
{
    struct stat st;

    if (stat(path, &st) == 0)
        return;
    mknod(path, S_IFCHR | 0600, makedev(major, minor));
}

static void init_pid1(void)
{
    ensure_dir("/proc");
    ensure_dir("/sys");
    ensure_dir("/dev");
    ensure_dir("/tmp");
    ensure_dir("/etc");
    ensure_dir("/var/log");
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, "mode=0755");
    ensure_node("/dev/console", 5, 1);
    ensure_node("/dev/null", 1, 3);
    ensure_node("/dev/ttyS0", 4, 64);
    ensure_node("/dev/urandom", 1, 9);

    if (!isatty(0)) {
        int fd = open("/dev/console", O_RDWR);
        if (fd < 0)
            fd = open("/dev/ttyS0", O_RDWR);
        if (fd >= 0) {
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2)
                close(fd);
        }
    }
}

static void print_banner(void)
{
    printf("\n");
    printf("  %s %s\n", RW_NAME, RW_VERSION);
    printf("  %s\n", g_board.model);
    printf("  %s / %s\n\n", g_board.name, g_board.arch);
}

static void usage(const char *argv0)
{
    printf("usage: %s [--cli] [--no-login] [--exec command] [--version]\n", argv0);
}

int main(int argc, char **argv)
{
    const char *exec_cmd = NULL;
    int no_login = 0;
    int force_cli = 0;
    int is_pid1 = (getpid() == 1);
    int i;
    char logpath[512];

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--version")) {
            printf("%s %s\n", RW_NAME, RW_VERSION);
            return 0;
        } else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            usage(argv[0]);
            return 0;
        } else if (!strcmp(argv[i], "--no-login")) {
            no_login = 1;
        } else if (!strcmp(argv[i], "--cli")) {
            force_cli = 1;
        } else if (!strcmp(argv[i], "--exec") && i + 1 < argc) {
            exec_cmd = argv[++i];
            force_cli = 1;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);

    if (is_pid1)
        init_pid1();

    board_detect();
    rw_path("var/log/routerwr.log", logpath, sizeof(logpath));
    rw_log_init(logpath);
    license_init();
    update_init();
    config_init_defaults();
    if (is_pid1)
        net_module_init();

    rw_log_set_console(0);
    config_load();
    rw_log_set_console(1);
    /* Keep the libc resolver (/etc/resolv.conf) in sync with /ip dns so tools
     * such as BusyBox wget can resolve update hostnames. */
    services_dns_write_resolv_conf();
    if (g_cfg.nusers == 0)
        config_add_user("admin", "", "full", NULL);
    if (g_cfg.identity[0] == '\0')
        rw_strlcpy(g_cfg.identity, RW_NAME, sizeof(g_cfg.identity));
    if (is_pid1 && config_has_default_password()) {
        int u;
        for (u = 0; u < g_cfg.nusers; u++) {
            rw_user *usr = &g_cfg.users[u];
            if (!usr->disabled && !strcmp(usr->group, "full") &&
                usr->hash[0] == '\0')
                rw_log(1, "system",
                       "warning: user %s has no password; set one with /user set %s password=...",
                       usr->name, usr->name);
        }
    }
    if (is_pid1) {
        config_apply_firewall();
        config_bringup();
        config_apply_routes();
        license_enforce();
        license_monitor_start();
        services_start();
        web_start();
    }
    update_boot_apply();

    if (g_cfg.identity[0] != '\0') {
        if (sethostname(g_cfg.identity, strlen(g_cfg.identity)) != 0) {
            /* best effort: the configured identity is still saved */
        }
    }

    if (exec_cmd != NULL) {
        int rc = cli_exec_line(exec_cmd);
        config_save();
        return rc == 0 ? 0 : 1;
    }

    if (!is_pid1 || force_cli) {
        if (!no_login) {
            char user[64];
            if (!cli_login(user, sizeof(user)))
                return 1;
            return cli_run(user);
        }
        return cli_run("admin");
    }

    print_banner();
    for (;;) {
        char user[64];
        if (!cli_login(user, sizeof(user)))
            continue;
        cli_run(user);
        printf("\n");
    }
    return 0;
}
