#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/socket.h>

/* Sets SO_MARK on every connect(2) so a probe can leave the machine
   without being fed back into the qday nftables redirect. The mark value
   matches the nftables rule (decimal 113 == 0x71) unless QDAY_SO_MARK
   overrides it. This is not cryptographic code. */

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    static int (*real_connect)(int, const struct sockaddr *, socklen_t);
    int mark = 113;
    const char *env;
    if (!real_connect) {
        real_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
    }
    env = getenv("QDAY_SO_MARK");
    if (env && env[0]) {
        mark = atoi(env);
    }
    if (mark > 0) {
        setsockopt(sockfd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    }
    return real_connect(sockfd, addr, addrlen);
}
