/* SIBERIA SANDBOX e2e test sample — harmless ELF imitating a miner/bot.
 * Build: gcc -O2 -o net_elf net_elf.c */
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *POOL = "stratum+tcp://pool.example-mine.ru:3333";

int main(void) {
    char buf[256];
    prctl(PR_SET_NAME, "kworker/0:1", 0, 0, 0);           /* masquerade */
    FILE *st = fopen("/proc/self/status", "r");           /* anti-debug check */
    if (st) { while (fgets(buf, sizeof buf, st)) {} fclose(st); }

    mkdir("/tmp/.cache", 0700);                            /* hidden drop */
    FILE *f = fopen("/tmp/.cache/config.json", "w");
    if (f) { fprintf(f, "{\"pools\":[{\"url\":\"%s\"}]}\n", POOL); fclose(f); }

    struct addrinfo *res = NULL;                           /* DNS + connect */
    if (getaddrinfo("pool.example-mine.ru", "3333", NULL, &res) == 0) freeaddrinfo(res);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(3333)};
    inet_pton(AF_INET, "203.0.113.10", &sa.sin_addr);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        const char *login = "{\"method\":\"login\",\"params\":{\"agent\":\"xmrig/6.21\"}}\n";
        if (write(s, login, strlen(login)) < 0) perror("write");
    }
    close(s);
    return 0;
}
