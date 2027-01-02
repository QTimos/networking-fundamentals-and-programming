#include "http_server.h"


void usage(void) {
	char *help = "\
Usage:\n\
\t%s [PORT]\n\
\n\
Options:\n\
\tPORT\tUnprivileged port number to listen on (1024-65535, default: 8080)\n";
	write(1, help, strlen(help));
}

void setup_address_for_ipv4(struct sockaddr_in *address, int port)
{
	memset(address, 0, sizeof(*address));
	address->sin_family = AF_INET;
	address->sin_port = htons(port);
	address->sin_addr.s_addr = INADDR_ANY;
}

char *read_request_headers_from_socket(int fd)
{
	char *buffer = malloc(TENKBYTES);
	if (!buffer) return NULL;
	buffer[0] = '\0';
	ssize_t bytes_read = 0;
	ssize_t data_len = 0;
	ssize_t max_size = TENKBYTES;
	while (true)
	{
		if (data_len + 2 >= max_size)
		{
			max_size *= 2;
			char *new_buf = realloc(buffer, max_size);
			if (!new_buf)
			{
				free(buffer);
				return NULL;
			}
			buffer = new_buf;
		}
		bytes_read = read(fd, buffer + data_len, 1);
		if (bytes_read <= 0)
		{
			free(buffer);
			return NULL;
		}
		data_len += bytes_read;
		buffer[data_len] = '\0';
		if (data_len >= 4 &&
				buffer[data_len-1] == '\n' && buffer[data_len-2] == '\r' &&
				buffer[data_len-3] == '\n' && buffer[data_len-4] == '\r')
		{
			return buffer;
		}
	}
}

char **parse_start_line(char *start_line)
{
	char **fields = malloc(sizeof(char *) * START_LINE_FIELDS);
	if (!fields) return NULL;
	char *next_field = "";
	size_t i = 0;
	while (next_field && i < (START_LINE_FIELDS - 1))
	{
		fields[i] = start_line;
		next_field = strstr(start_line, " ");
		if (!next_field)
		{
			i++;
			break;
		}
		*next_field = '\0';
		start_line = next_field + 1;
		i++;
	}
	fields[i] = NULL;
	return fields;
}

HttpHeaderT *parse_headers(char *header_start)
{
	HttpHeaderT *parsed_headers = malloc(sizeof(HttpHeaderT) * MAX_HEADER_LINES);
	if (!parsed_headers) return NULL;
	size_t i = 0;
	char *line = header_start;
	while (line && *line != '\0')
	{
		if (i >= (MAX_HEADER_LINES - 1)) break;
		char *next_line = strstr(line, "\r\n");
		if (next_line)
		{
			*next_line = '\0';
		}
		if (*line == '\0')
		{
			break;
		}
		char *colon = strchr(line, ':');
		if (colon)
		{
			*colon = '\0';
			char *key = line;
			char *value = colon + 1;
			while (*value == ' ' || *value == '\t')
			{
				value++;
			}
			parsed_headers[i].key = key;
			parsed_headers[i].val = value;
			i++;
		}
		if (next_line)
		{
			line = next_line + 2;
		}
		else
		{
			break;
		}
	}
	parsed_headers[i].key = NULL;
	parsed_headers[i].val = NULL;
	return parsed_headers;
}

int from_hex_to_dec(char c)
{
	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	if (c >= 'A' && c <= 'F')
		return (c - 'A' + 10);
	return -1;
}

bool path_is_valid(char *path)
{
	char *src = path;
	char *dst = path;
	while (*src)
	{
		char current_char;
		if (*src == '%')
		{
			if (src[1] == '\0' || src[2] == '\0')
				return false;
			int hi = from_hex_to_dec(src[1]);
			int lo = from_hex_to_dec(src[2]);
			if (hi == -1 || lo == -1)
				return false;
			current_char = (char)((hi << 4) | lo);
			if (current_char == '\0')
				return false;
			src += 3;
		}
		else
		{
			current_char = *src;
			src++;
		}
		unsigned char u_char = (unsigned char)current_char;
		if (u_char <= 32 || u_char >= 127)
			return false;
		*dst = current_char;
		dst++;
	}
	*dst = '\0';
	char *token = path;
	int depth = 0;
	if (path[0] != '/')
		return false;
	while (*token)
	{
		if (*token == '/')
		{
			token++;
			if (*token == '/') continue; 
			if (token[0] == '.' && (token[1] == '/' || token[1] == '\0'))
			{
				token++;
				continue;
			}
			if (token[0] == '.' && token[1] == '.' && (token[2] == '/' || token[2] == '\0'))
			{
				depth--;
				if (depth < 0) return false;
				token += 2;
				continue;
			}
			if (*token != '\0') depth++;
		}
		else
		{
			token++;
		}
	}
	return true;
}

void validate_start_line_and_set_state(char **start_segments, bool *error, HttpRequestT *request)
{
	if (!start_segments[0] || !start_segments[1] || !start_segments[2])
	{
		*error = true;
		return;
	}
	char *method = start_segments[0];
	char *path = start_segments[1];
	char *protocolv = start_segments[2];
	if (!strcmp(method, "GET"))
		request->method = GET;
	else if (!strcmp(method, "POST"))
		request->method = POST;
	else if (!strcmp(method, "PUT"))
		request->method = PUT;
	else if (!strcmp(method, "DELETE"))
		request->method = DELETE;
	else if (!strcmp(method, "HEAD"))
		request->method = HEAD;
	else if (!strcmp(method, "OPTIONS"))
		request->method = OPTIONS;
	else if (!strcmp(method, "PATCH"))
		request->method = PATCH;
	else *error = true;
	if (strlen(path) > TENKBYTES)
	{
		*error = true;
		return;
	}
	if (!path_is_valid(path))
	{
		*error = true;
		return;
	}
	request->path = path;
	if (strcmp(protocolv, "HTTP/1.1"))
		*error = true;
}

char *read_body_from_socket(int fd, int len)
{
	char *body = malloc(sizeof(char) * len);
	if (!body)
		return NULL;
	size_t bytes = read(fd, body, len);
	if (bytes != (size_t)len)
	{
		free(body);
		return NULL;
	}
	return body;
}

char *get_mime_type(char *path)
{
	char *ext = strchr(path+1, '.');
	if (!ext) return "application/octet-stream";
	if (!strcmp(ext, ".html") || !strcmp(ext, ".htm")) return "text/html";
	if (!strcmp(ext, ".css")) return "application/css";
	if (!strcmp(ext, ".js")) return "application/js";
	if (!strcmp(ext, ".json")) return "application/json";
	if (!strcmp(ext, ".png")) return "image/png";
	if (!strcmp(ext, ".jpg") || !strcmp(ext, ".jpeg")) return "image/jpeg";
	if (!strcmp(ext, ".ico")) return "image/ico";
	return "text/plain";
}

void handle_static_file_request(int fd, char *requested_path, char *root)
{
	char local_path[512];
	if (!strcmp(requested_path, "/"))
		snprintf(local_path, sizeof(local_path), "%s/index.html", root);
	else
		snprintf(local_path, sizeof(local_path), "%s/%s", root, requested_path);
	int file_fd = open(local_path, O_RDONLY);
	if (file_fd < 0)
	{
		char *msg = "HTTP/1.1 404 Not Found\r\nContent-Length: 23\r\nContent-Type: text/html\r\n\r\n<h1>404 Not Found</h1>";
		write(fd, msg, strlen(msg));
		return;
	}
	struct stat file_stat;
	if (fstat(file_fd, &file_stat) < 0)
	{
		char *msg = "HTTP/1.1 500 Internal Error\r\nContent-Length: 0\r\n\r\n";
		write(fd, msg, strlen(msg));
		close(file_fd);
		return;
	}
	char header_buffer[512];
	char *mime_type = get_mime_type(local_path);
	int header_len =  snprintf(header_buffer, sizeof(header_buffer), 
		"HTTP/1.1 200 OK\r\n"
		"Content-Type: %s\r\n"
		"Content-Length: %lld\r\n"
		"Connection: close\r\n"
		"\r\n",
		mime_type,
		(long long)file_stat.st_size
	);
	write(fd, header_buffer, header_len);
	// write(1, "\n--------------------------------------------------------\n", 58);
	// write(1, header_buffer, header_len);
	char send_buffer[4096];
	ssize_t read_bytes;

	// for debugging
	// char *dup;
	// size_t i = 0;
	// while (!(dup = strdup(mime_type)))
	// {
	// 	if (i > 100)
	// 		exit(1);
	// 	dup = strdup(mime_type);
	// 	i++;
	// }
	// char *type = strtok(dup, "/");

	while ((read_bytes = read(file_fd, send_buffer, sizeof(send_buffer))) > 0)
	{
		write(fd , send_buffer, read_bytes);

		// for debugging
		// if (strcmp(type, "image") != 0)
		// 	write(1 , send_buffer, read_bytes);

	}

	//for debugging
	// write(1, local_path, strlen(local_path));
	// free(dup);
	//
	// write(1, "\n--------------------------------------------------------\n", 58);
	close(file_fd);
}

void tcp_server_setup_and_loop(int port, char *root)
{
	int server_fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(server_fd >= 0);
	int opt = 1;
	setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	struct sockaddr_in address;
	setup_address_for_ipv4(&address, port);
	int ret = bind(server_fd, (struct sockaddr *)&address, sizeof(address));
	assert(ret == 0);
	ret = listen(server_fd, MAX_PENDING_CONNECTIONS);
	assert(ret == 0);
	while (true)
	{
		struct sockaddr_in client_addr;
		socklen_t client_len = sizeof(client_addr);
		int fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
		if (fd <= 0) continue;
		HttpRequestT request = {0};
		char *raw_request = read_request_headers_from_socket(fd);
		// printf("%s\n", raw_request);
		if (!raw_request)
		{
			close(fd);
			continue;
		}
		char *header_start = strstr(raw_request, "\r\n");
		char **start_segments = NULL;
		HttpHeaderT *header_lines = NULL;
		bool error = false;
		if (header_start)
		{
			*header_start = '\0';
			header_start += 2;
			start_segments = parse_start_line(raw_request);
			if (start_segments)
			{
				validate_start_line_and_set_state(start_segments, &error, &request);
				header_lines = parse_headers(header_start);
				if (header_lines)
				{
					int idx = 0;
					while (header_lines[idx].key)
					{
						if (!strcmp(header_lines[idx].key, "Content-Length"))
						{
							int len = atoi(header_lines[idx].val);
							if (len >= 0)
							{
								request.content_length = len;
								char *body = read_body_from_socket(fd, len);
								if (body)
									request.body = body;
								else
								{
									error = true;
									break;
								}
							}
							else
								error = true;
						}
						idx++;
					}
				}
				else
					error = true;
			}
			else
				error = true;
		}
		else
			error = true;
		if (error)
		{
			const char *bad_req = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
			write(fd, bad_req, strlen(bad_req));
		}
		else
		{
			if (request.method == GET)
				handle_static_file_request(fd, request.path, root);
			else if (request.method == POST)
			{
				// To be implemented
			}
			else if (request.method == PUT)
			{
				// To be implemented
			}
			else if (request.method == DELETE)
			{
				// To be implemented
			}
			else if (request.method == HEAD)
			{
				// To be implemented
			}
			else if (request.method == OPTIONS)
			{
				// To be implemented
			}
			else if (request.method == PATCH)
			{
				// To be implemented
			}
			else
			{
				char *msg = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n";
				write(fd, msg, strlen(msg));
			}
		}
		free(start_segments);
		free(header_lines);
		free(raw_request);
		close(fd);
	}
}

int main(int argc, char **argv)
{
	char *root;
	int port = 8080;
	if (argc > 3) {
		usage();
		return 1;
	}
	if (argc < 2) {
		usage();
		return 1;
	}
	if (argc == 3) {
		int port_i = atoi(argv[1]);
		if (!(1024 <= port && port <= 65535)) {
			usage();
			return 1;
		}
		port = port_i;
		root = strdup(argv[2]);
	}
	if (argc == 2) {
		root = strdup(argv[1]);
	}
	tcp_server_setup_and_loop(port, root);
	return 0;
}
