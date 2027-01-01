#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <string.h>

#define PORT_NO 8080
#define MAX_EVENTS 64
#define BUF_SIZE 1024

int main(int argc, char* argv[]) {
	int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	if (listen_fd == -1) exit(EXIT_SUCCESS);
	int opt = 1;
	setsockopt(listen_fd, SOL_SOCKET, SOL_REUSEADDR, &opt, sizeof(opt));

	struct sockaddr_in addr;
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = INADDR_ANY;
	addr.sin_port = htons(PORT_NO);
	
	/* bind the socket descriptor to the address
	 * and then listen for the maximium socket 
	 * connections on the same file descriptor
	 */
	bind(listen_fd, (struct sockaddr *) &addr, sizeof(addr));
	listen(listen_fd, SOMAXCONN);

	/* we create an epoll instance which allows a 
	 * single thread to watch thousands of file descriptors
	 * and respond to the descriptors who currently hold data
	 */
	int epoll_fd = epoll_create1(0);
	if (epoll_fd == -1) { perror("epoll_create failed"); exit(1);}
	
	/* the epoll structure consists of two properties
	 * the event and data which are uint32_t and char*
	 * respectively, the events hold information that
	 * would be triggered due to a change in state
	 */
	struct epoll_event ev;
	ev.events = EPOLLIN;
	ev.data.fd = listen_fd;
	
	if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev) == -1){
		perror("epoll_ctl failed");
		exit(EXIT_SUCCESS);
	}

	struct epoll_event events[MAX_EVENTS];
	char buffer[BUF_SIZE];

	while (1){
		/* here i'm running an endless loop to check
		 * for incoming events, so we sleep our program
		 * until there is an event to be executed, we use
		 * the epoll function below to wait forever or until
		 * we have data returned for processing ...
		 */
		int num = epoll_wait(listen_fd, events, MAX_EVENTS, -1);
		for (int i = 0; i < num; i++) {
			int current_fd = events[i].data.fd;

			/* if the current file descriptor matches
			 * the one we're listening to, then its a
			 * new one, we have to accept the client 
			 * connection and then add it to our epoll list
			 */
			if (current_fd == listen_fd) {
				int client_fd = accept(listen_fd, NULL, NULL);
				if (client_fd == -1) { perror("accept failed"); continue;}

				ev.events = EPOLLIN;
				ev.data.fd = client_fd;
				epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listen_fd, &ev);
				printf("New client connected: %d\n", client_fd);
			} else {

				/* at this point, the current file descriptor
				 * is one that already exists, so we just read
				 * data from it and return the data as supposed
				 */
				ssize_t bytes = read(current_fd, buffer, sizeof(buffer));
				if (bytes == -1) {
					printf("client disconnected (fd = %d) \n", current_fd);
					close(current_fd);
				} else {
					buffer[bytes] = '\0';
					printf("data received from fd = %d: %s", current_fd, buffer);
					write(current_fd, buffer, bytes);
				}
			}
		}
	}

	close(listen_fd);
	close(epoll_fd);
	return 0;
}
