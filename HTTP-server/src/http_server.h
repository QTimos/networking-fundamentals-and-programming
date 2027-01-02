#ifndef HTTP_SERVER_H
# define HTTP_SERVER_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>

#define TENKBYTES 10240
#define MAX_HEADER_LINES 129
#define START_LINE_FIELDS 4
#define MAX_PENDING_CONNECTIONS 10

typedef enum { GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH } HttpMethodE;

typedef struct {
	char *key;
	char *val;
} HttpHeaderT;

typedef struct {
	HttpMethodE method;
	char *path;
	int content_length;
	char *body;
} HttpRequestT;
#endif
