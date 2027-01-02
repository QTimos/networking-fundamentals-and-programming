CC=cc
EFLAGS= -Wall -Wextra
OFLAGS= -O3
SRCS= src/main.c
OBJS=$(SRCS:.c=.o)
NAME=http_server

all: $(NAME)

$(NAME): $(OBJS) src/http_server.h
	$(CC) $(EFLAGS) $(OFLAGS) -o $@ $< -I src/

%.o: %.c src/http_server.h
	$(CC) $(EFLAGS) $(OFLAGS) -o $@ -c $< -I src/

clean:
	@rm -rf $(OBJS)

fclean: clean
	@rm -rf $(NAME)

re: fclean all

.PHONY: all clean fclean
