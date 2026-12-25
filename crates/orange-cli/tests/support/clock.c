/* Loaded into a node, moves its clock ORANGE_CLOCK_AHEAD seconds ahead, so
 * that a test can let the months pass that a file is paid for. */
#include <stdlib.h>
#include <time.h>

static int ahead(clockid_t id, struct timespec *t, int result) {
    const char *seconds = getenv("ORANGE_CLOCK_AHEAD");
    if (id == CLOCK_REALTIME && seconds) t->tv_sec += atol(seconds);
    return result;
}

#ifdef __APPLE__
static int moved(clockid_t id, struct timespec *t) {
    return ahead(id, t, clock_gettime(id, t));
}
__attribute__((used, section("__DATA,__interpose"))) static struct {
    const void *new_function, *old_function;
} interpose = {(const void *)moved, (const void *)clock_gettime};
#else
#include <sys/syscall.h>
#include <unistd.h>
int clock_gettime(clockid_t id, struct timespec *t) {
    return ahead(id, t, (int)syscall(SYS_clock_gettime, id, t));
}
#endif
