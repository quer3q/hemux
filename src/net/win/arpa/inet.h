// For the C part of Blood's quic package on Windows, which is written for POSIX: what it uses of <arpa/inet.h>,
// <netinet/in.h>, <sys/socket.h> and <pthread.h>, over Winsock. hemux moves the datagrams itself, so the socket
// calls at that file's end only have to compile: they do not set errno here.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stddef.h>

typedef ptrdiff_t ssize_t;
struct iovec {
    void *iov_base;
    size_t iov_len;
};

typedef INIT_ONCE pthread_once_t;
#define PTHREAD_ONCE_INIT INIT_ONCE_STATIC_INIT
static BOOL CALLBACK hx_once(PINIT_ONCE once, PVOID f, PVOID *context) {
    (void)once, (void)context;
    ((void (*)(void))f)();
    return TRUE;
}
static inline int pthread_once(pthread_once_t *once, void (*f)(void)) {
    return InitOnceExecuteOnce(once, hx_once, (PVOID)f, NULL) ? 0 : -1;
}

// Winsock takes char buffers and int lengths.
#define setsockopt(s, level, name, value, n) setsockopt((s), (level), (name), (const char *)(value), (n))
#define sendto(s, p, n, flags, to, len) sendto((s), (const char *)(p), (int)(n), (flags), (to), (len))
#define send(s, p, n, flags) send((s), (const char *)(p), (int)(n), (flags))
#define recvfrom(s, p, n, flags, from, len) recvfrom((s), (char *)(p), (int)(n), (flags), (from), (len))
