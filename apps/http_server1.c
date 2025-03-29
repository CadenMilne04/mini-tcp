/*
 * CS 1652 Project 1
 * (c) Jack Lange, 2020
 * (c) Amy Babay, 2022
 * (c) <Student names here>
 *
 * Computer Science Department
 * University of Pittsburgh
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <petnet.h>
#include <petnet_socket_api.h>

#include <petlib/pet_util.h>
#include <petlib/pet_log.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define BUFSIZE 1024
#define FILENAMESIZE 100

struct petnet * petnet = NULL;

static int 
__init_petnet()
{
	petnet = petnet_init_from_config("./config.json");

	if (petnet == NULL) {
		printf("Error initializing Petnet\n");
		return -1;
	}

	petnet_run(petnet);

	return 0;
}

static int handle_connection(int sock) {

	char *ok_response_f = "HTTP/1.0 200 OK\r\n"
						  "Content-type: text/plain\r\n"
						  "Content-length: %d \r\n\r\n";

	char *notok_response = "HTTP/1.0 404 FILE NOT FOUND\r\n"
						   "Content-type: text/html\r\n\r\n"
						   "<html><body bgColor=black text=white>\n"
						   "<h2>404 FILE NOT FOUND</h2>\n"
						   "</body></html>\n";

	/* first read loop -- get request and headers*/
	int len;
	char request[BUFSIZE];
	if ((len = petnet_recv(sock, request, sizeof(request) - 1)) <= 0) {
		fprintf(stderr, "tcp_server: recv error\n");
		return -1;
	}

	/* Print out received message (just for illustration) */
	printf("Received %d bytes: %s\n", len, request);

	/* parse request to get file name */
	/* Assumption: this is a GET request and filename contains no spaces*/
	char *get_message = strstr(request, "GET ");
	char *file_name = get_message + strlen("GET ");
	file_name = strtok(file_name, " ");
	if (file_name == NULL) {
		fprintf(stderr, "failed to parse the file_name");
		return -1;
	}

	/* open and read the file */
	FILE *file = fopen(file_name, "rb");
	if (file == NULL) {
		if (petnet_send(sock, notok_response, len) <= 0) {
			fprintf(stderr, "file not found");
			return -1;
		}
		close(sock);
		return -1;
	}
	fseek(file, 0, SEEK_END);
	int file_length = ftell(file);
	rewind(file);

	char *file_contents = malloc(file_length);
	if (file_contents == NULL) {
		fprintf(stderr, "Memory allocation error\n");
		fclose(file);
		return -1;
	}

	size_t read_size = fread(file_contents, 1, file_length, file);
	if (read_size != (size_t)file_length) {
		fprintf(stderr, "Error reading file into buffer\n");
		free(file_contents);
		fclose(file);
		return -1;
	}

	fclose(file);

	/* send response */
	int response_size = strlen(ok_response_f) + 20 + 100;

	char *response = malloc(response_size);
	if (response == NULL) {
		fprintf(stderr, "could not allocate enough size for the header response");
		return -1;
	}

	int ret = asprintf(&response, ok_response_f, file_length);
	if (ret == -1) {
		fprintf(stderr, "asprintf failed");
		return -1;
	}

	/* send header to client */
	if (petnet_send(sock, response, strlen(response)) <= 0) {
		fprintf(stderr, "tcp_server: send error");
		return -1;
	}

	/* Send message to client */
	if (petnet_send(sock, file_contents, file_length) <= 0) {
		fprintf(stderr, "tcp_server: send file error");
		return -1;
	}

	/* close socket and free pointers */
	free(response);
	free(file_contents);
	petnet_close(sock);
	return 0;
}

int main(int argc, char **argv) {
	int ret     = 0;

	ret = __init_petnet();

	if (ret != 0) {
		log_error("Petnet failed to initialize\n");
		return -1;
	}
	int server_port = -1;
	int sock = -1;

	/* parse command line args */
	if (argc != 2) {
		fprintf(stderr, "usage: http_server1 port\n");
		exit(-1);
	}

	server_port = atoi(argv[1]);

	if (server_port < 1500) {
		fprintf(stderr, "INVALID PORT NUMBER: %d; can't be < 1500\n", server_port);
		exit(-1);
	}

	/* initialize and make socket */
	if ((sock = petnet_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) < 0) {
		fprintf(stderr, "Couldn't create socket\n");
		exit(-1);
	}

	/* set server address */
	struct sockaddr_in saddr;
	memset(&saddr, 0, sizeof(saddr));
	saddr.sin_family = AF_INET;
	saddr.sin_addr.s_addr = INADDR_ANY;
	saddr.sin_port = htons(server_port);

	/* bind listening socket */
	if (petnet_bind(sock, (struct sockaddr *)&saddr, sizeof(saddr)) < 0) {
		fprintf(stderr, "Couldn't bind socket\n");
		exit(-1);
	}

	/* start listening */
	// listen(socket, <backlog>)
	if (petnet_listen(sock, 32) < 0) {
		fprintf(stderr, "Couldn't listen on socket\n");
		exit(-1);
	}

	/* connection handling loop: wait to accept connection */
	int c;
	while (1) {
		/* Read data from newly created socket c */
		struct sockaddr_in daddr;
		socklen_t daddr_len = 0;
		if ((c = petnet_accept(sock, (struct sockaddr *)&daddr, &daddr_len)) >= 0) {
			handle_connection(c);
		}
	}
}
