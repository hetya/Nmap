#ifndef FT_NMAP_H
# define FT_NMAP_H

# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <unistd.h>
# include <pthread.h>
# include <stdbool.h>
# include <sys/socket.h>
# include <sys/time.h>
# include <arpa/inet.h>
# include <netinet/ip.h>
# include <netinet/if_ether.h>
# include <netinet/ip_icmp.h>
# include <netinet/tcp.h>
# include <netinet/udp.h>
# include <errno.h>
# include <pcap/pcap.h>
# include <netdb.h>
# include <getopt.h>

typedef struct s_port_map
{
    const int	port;
    const char	*name;
} t_port_map;

# define GET_ADDR_ERR stderr, "ft_nmap: Could not get local address: %s\n", strerror(errno)
# define PCAP_INIT_ERR stderr, "ft_nmap: Could not initialise libpcap: %s\n", errbuf
# define PCAP_DEVICE_NOT_FOUND stderr, "ft_nmap: Network device not found: %s\n", errbuf
# define PCAP_HANDLE_ERR stderr, "ft_nmap: Problem occurred when preparing for packet capture: %s\n", errbuf
# define MALLOC_ERR stderr, "ft_nmap: Could not allocate memory: %s\n", strerror(errno)
# define THREAD_CREATE_ERR stderr, "ft_nmap: Could not create threads: %s\n", strerror(errno)
# define MUTEX_INIT_ERR stderr, "ft_nmap: Could not initialise mutex: %s\n", strerror(errno)
# define TIME_ERR stderr, "ft_nmap: Could not retrieve current time\n"
# define SOCK_ERR stderr, "ft_nmap: Could not open sockets: %s\n", strerror(errno)
# define CONNECT_ERR stderr, "ft_nmap: Error occurred when try to connect : %s\n", strerror(errno)
# define BIND_ERR stderr, "ft_nmap: Couldn't bind the socket: %s\n", strerror(errno)
# define SOCK_OPT_ERR stderr, "ft_nmap: Couldn't set socket options: %s\n", strerror(errno)
# define SEND_ERR stderr, "ft_nmap: Error occurred when sending packet: %s\n", strerror(errno)
# define SOCK_NAME_ERR stderr, "ft_nmap: Error occurred when reading source port: %s\n", strerror(errno)
# define PCAP_FILTER_PARSE_ERR stderr, "ft_nmap: Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle)
# define PCAP_FILTER_INSTALL_ERR stderr, "ft_nmap: Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle)

# define PCAP_FILTER_MAX_SIZE 124
# define PACKET_WAVE_SIZE 100
# define SEND_WINDOW 10
# define PACKET_BUFFER_TIMEOUT 1000
# define PACKET_TIMEOUT 1100
# define SLL_HEADER_LEN 16
# define MAX_THREADS 250
# define DEFAULT_THREADS 0

// First element must be 0 and SCAN_SYN, and last elements must be SCAN_UDP and SCAN_COUNT
enum e_scan
{
	SCAN_SYN=0,
	SCAN_NULL,
	SCAN_FIN,
	SCAN_XMAS,
	SCAN_ACK,
	SCAN_UDP,
	SCAN_COUNT
};

enum e_scan_result
{
	OPEN,
	CLOSED,
	FILTERED,
	OPEN_FILTERED,
	UNFILTERED,
	NO_RESPONSE,
	UNKNOWN
};

enum e_scan_status
{
	PENDING,
	SENT,
	RESENT,
	DONE
};

struct pseudoTcpHeader {
    uint32_t ip_src;
    uint32_t ip_dst;
    uint8_t zero;
    uint8_t protocol;
    uint16_t tcp_len;
    struct tcphdr tcph;
};

typedef struct s_task
{
	in_addr_t		ip;
	int					port;
	enum e_scan			scan;
	enum e_scan_status	status;
	struct timeval		send_time;
	enum e_scan_result	result;
	bool 				taken;
} t_task;

typedef struct s_nmap
{
	pthread_t		*threads;
	int				nb_threads;
	bool			thread_stop;
	pthread_mutex_t lock_thread_stop;
    int             nb_tasks;
	int				nb_tasks_done;
	pthread_mutex_t lock_nb_tasks_done;
	t_task			*task_list;
	struct timeval	start_time;
	pthread_mutex_t	lock_task_list;
	char			**rcv_buf;
	int				rcv_buf_r;
	pthread_mutex_t lock_rcv_buf_r;
	int				rcv_buf_w;
	pthread_mutex_t	lock_rcv_buf_w;
	int				sock_raw;
	int				sockfds[SCAN_COUNT];
	int				ports[SCAN_COUNT];
	in_addr_t		localAddress;
	pcap_t			*pcap_handle;
} t_nmap;


typedef struct s_parsing t_parsing;

int  parsing(t_nmap *nmap, int argc, char **argv);
void print_summary(t_nmap *nmap, t_parsing *parsing);
void print_result(t_nmap *nmap);
int	*sort_ports(int *tab, size_t len);
const char *get_service_name(int port);

void cleanup(t_nmap * nmap);

void start_threads(t_nmap * nmap);
void get_local_variables(int * r, int * w, int * done, t_nmap * nmap);
void * thread_routine (void * data);

void start_pcap(t_nmap * nmap);
void packet_handler(u_char * args, const struct pcap_pkthdr * packet_header, const u_char * packet_body);
void check_resend(t_nmap * nmap);
void send_packet(int tack_index, t_nmap * nmap);
bool filter(const u_char *packet_body, int task_index, t_nmap * nmap);
bool is_pkt_port_in_ports(int port, t_nmap * nmap);
bool is_pkt_sent(unsigned int ip, uint16_t port, int task_index, t_nmap * nmap);

void execute_scan(int read_index, t_nmap * nmap);
enum e_scan get_scan_from_port(int port, t_nmap * nmap);
enum e_scan get_scan_from_flags(struct tcphdr * hdr);
void set_task_status(int port, unsigned int ip, enum e_scan scan, enum e_scan_result result, t_nmap * nmap);
void resolve_no_response(t_nmap * nmap);

uint16_t	checksum(void *struct_ptr, int len);

#endif
