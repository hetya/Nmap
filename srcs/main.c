# include "ft_nmap.h"

void init(t_nmap * nmap) {
	struct sockaddr_in addr;
	socklen_t addrlen = sizeof(addr);
	char errbuf[PCAP_ERRBUF_SIZE];
    int timeout_limit = PACKET_BUFFER_TIMEOUT;

	// Allocate memory for packet receive buffer
	nmap->rcv_buf = malloc(nmap->nb_tasks * sizeof(char*) * 2);
	if (!nmap->rcv_buf) {
		free(nmap->task_list);
		fprintf(MALLOC_ERR);
		exit(1);
	}
	// Set minimum number of threads to 1
	if (nmap->nb_threads == 0)
		nmap->nb_threads = 1;
	// Allocate memory for the pthread struct array
	nmap->threads = malloc(nmap->nb_threads * sizeof(pthread_t));
	if (!nmap->threads) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		fprintf(MALLOC_ERR);
		exit(1);
	}
	// Open sockets for sending the packets. One socket per scan type is needed
	// so that each scan type can have a different dynamic port
	for (int i = SCAN_SYN ; i < SCAN_UDP ; i++) {
		nmap->sockfds[i] = socket(AF_INET, SOCK_STREAM, 0);
    	if (nmap->sockfds[i] == -1) {
    	    free(nmap->task_list);
			free(nmap->rcv_buf);
			free(nmap->threads);
			for (int j = SCAN_SYN ; j < i ; j++)
				close(nmap->sockfds[j]);
    	    fprintf(SOCK_ERR);
    	    exit(1);
    	}
	}
	// Open udp socket
	nmap->sockfds[SCAN_UDP] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (nmap->sockfds[SCAN_UDP] == -1) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int i = 0 ; i < SCAN_UDP ; i++)
			close(nmap->sockfds[i]);
        fprintf(SOCK_ERR);
        exit(1);
    }
	// Setup sockets for binding
    bzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
	// Bind sockets so they have a dynamic port
	for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++) {
		if (bind(nmap->sockfds[i], (struct sockaddr*)&addr, sizeof(addr))) {
			free(nmap->task_list);
			free(nmap->rcv_buf);
			free(nmap->threads);
			for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
				close(nmap->sockfds[j]);
    	    fprintf(BIND_ERR);
    	    exit(1);
		}
	}
	// Get dynamic ports
	for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++) {
		if (getsockname(nmap->sockfds[i], (struct sockaddr*)&addr, &addrlen)) {
			free(nmap->task_list);
			free(nmap->rcv_buf);
			free(nmap->threads);
			for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
				close(nmap->sockfds[j]);
	        fprintf(SOCK_NAME_ERR);
			exit(1);
		}
		nmap->ports[i] = addr.sin_port;
	}
	// Open raw socket
	nmap->sock_raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
	if (nmap->sock_raw == -1) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
			close(nmap->sockfds[j]);
    	fprintf(SOCK_ERR);
    	exit(1);
	}
	// Set socket options
    if (setsockopt(nmap->sock_raw, IPPROTO_IP, IP_HDRINCL, &(int){1}, sizeof(int)) < 0)
    {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
			close(nmap->sockfds[j]);
        fprintf(SOCK_OPT_ERR);
        exit(1);
    }
	if (setsockopt(nmap->sock_raw, SOL_SOCKET, SO_BROADCAST, &(int){1}, sizeof(int)) == -1) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
			close(nmap->sockfds[j]);
		fprintf(SOCK_OPT_ERR);
		exit(1);
	}
	// Initialise read and write index for receive buffer
	nmap->rcv_buf_r = 0;
	nmap->rcv_buf_w = 0;
	// Initialise mutex for read index
	pthread_mutex_init(&nmap->lock_rcv_buf_r, NULL);
	// Initialise mutex for write index
	pthread_mutex_init(&nmap->lock_rcv_buf_w, NULL);
	// Initialise mutex for accessing task table
	pthread_mutex_init(&nmap->lock_task_list, NULL);
	// Initialise mutex for accessing number of tasks done
	pthread_mutex_init(&nmap->lock_nb_tasks_done, NULL);
	// Initialise mutex for accessing thread stop
	pthread_mutex_init(&nmap->lock_thread_stop, NULL);
	nmap->thread_stop = false;
	// Prepare packet capture library
	if (pcap_init(PCAP_CHAR_ENC_UTF_8, errbuf)) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
			close(nmap->sockfds[j]);
		fprintf(PCAP_INIT_ERR);
		exit(1);
	}
	/* Open device for live capture */
    nmap->pcap_handle = pcap_open_live("any", BUFSIZ, 1, timeout_limit, errbuf);
    if (!nmap->pcap_handle) {
		free(nmap->task_list);
		free(nmap->rcv_buf);
		free(nmap->threads);
		for (int j = SCAN_SYN ; j <= SCAN_COUNT ; j++)
			close(nmap->sockfds[j]);
        fprintf(PCAP_HANDLE_ERR);
        exit(1);
    }
}

void cleanup(t_nmap * nmap) {
	pthread_mutex_lock(&nmap->lock_thread_stop);
	nmap->thread_stop = true;
	pthread_mutex_unlock(&nmap->lock_thread_stop);
	for (int i = 0 ; i < nmap->nb_threads ; i++)
		pthread_join(nmap->threads[i], NULL);
	free(nmap->task_list);
	free(nmap->rcv_buf);
	free(nmap->threads);
	for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++)
		close(nmap->sockfds[i]);
	close(nmap->sock_raw);
	pthread_mutex_destroy(&nmap->lock_rcv_buf_r);
	pthread_mutex_destroy(&nmap->lock_rcv_buf_w);
	pthread_mutex_destroy(&nmap->lock_task_list);
	pthread_mutex_destroy(&nmap->lock_nb_tasks_done);
	pthread_mutex_destroy(&nmap->lock_thread_stop);
	for (int i = SCAN_SYN ; i < SCAN_COUNT ; i++)
		close(nmap->sockfds[i]);
	close(nmap->sock_raw);
    pcap_close(nmap->pcap_handle);
}

int main(int argc, char **argv)
{
	t_nmap nmap;
	bzero(&nmap, sizeof(t_nmap));

	if (getuid() != 0)
	{
		printf("You must be root to run this program\n");
		return (1);
	}
	memset(&nmap, 0, sizeof(nmap));
	int parsing_result = parsing(&nmap, argc, argv);
	if (parsing_result == 1)
		return (0);
	if (parsing_result == -1)
		return (1);
	printf("Scanning..\n");
	gettimeofday(&nmap.start_time, NULL);
	init(&nmap);
	start_threads(&nmap);
	start_pcap(&nmap);
	cleanup(&nmap);
	return (0);
}