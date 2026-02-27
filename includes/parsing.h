#ifndef PARSING_H
#define PARSING_H

#include "ft_nmap.h"
# include <ctype.h>

#define MAX_NUMBER_OF_PORT_TO_SCAN 1024

#define PARSING_SCAN_SYN (1 << 0)  // 000001
#define PARSING_SCAN_NULL (1 << 1) // 000010
#define PARSING_SCAN_FIN (1 << 2)  // 000100
#define PARSING_SCAN_XMAS (1 << 3) // 001000
#define PARSING_SCAN_ACK (1 << 4)  // 010000
#define PARSING_SCAN_UDP (1 << 5)  // 100000

typedef struct s_ip_linked_list
{
	in_addr_t				ip;
	struct s_ip_linked_list	*next;
} t_ip_linked_list;

typedef struct s_parsing
{
	int					*ports;
	size_t				size_of_ports_array;
	size_t				nb_ports;
	t_ip_linked_list	*ip_list;
	uint8_t				scans;
	FILE				*ip_file;
} t_parsing;

int		add_ip(t_parsing *parsing, in_addr_t ip);
void	clean_parsing(t_parsing *parsing);
void	clean_ip_list(t_ip_linked_list *list);

#endif