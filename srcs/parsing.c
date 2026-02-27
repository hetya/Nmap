# include "ft_nmap.h"
# include "parsing.h"


int64_t	resolve_hostname(char *hostname)
{
	struct addrinfo	hints;
	struct addrinfo	*res;
	int				status;
	in_addr_t 		resolved_ip;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_RAW;
	hints.ai_protocol = IPPROTO_ICMP;
	status = getaddrinfo(hostname, NULL, &hints, &res);
	if (status != 0)
	{
		fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(status));
		return (-1);
	}
	if (res == NULL)
	{
		fprintf(stderr, "Can't resolve hostname %s\n", hostname);
		return (-1);
	}
	resolved_ip = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
	freeaddrinfo(res);
	return (resolved_ip);
}

void	display_help()
{
	printf("Usage: ft_nmap [OPTIONS] <target>\n");
	printf("Options:\n");
	printf("  -h,\t--help\t\t\tPrint this help screen\n");
	printf("  -p,\t--ports\t\t\tPorts to scan (eg: 1-10 or 1,2,3 or 1,5-15)\n");
	printf("\t--ip=IP\t\t\tAddresses to scan in dot format\n");
	printf("  -f,\t--file=FILE\t\tFile name containing IP addresses to scan\n");
	printf("  -t,\t--speedup=THREAD\tNumber of threads to use (max %d)\n", MAX_THREADS);
	printf("  -s,\t--scan=SCAN\t\tSYN/NULL/FIN/XMAS/ACK/UDP\n");
}

void clean_parsing(t_parsing *parsing)
{
	if (parsing)
	{
		if (parsing->ip_file)
		{
			fclose(parsing->ip_file);
			parsing->ip_file = NULL;
		}
		clean_ip_list(parsing->ip_list);
		if (parsing->ports)
		{
			free(parsing->ports);
			parsing->ports = NULL;
		}
	}
}

int parse_scan_type(t_parsing *parsing, char *scan)
{
	char *delimiter;

	if (scan == NULL)
		return (-1);
	for (size_t i = 0; i < strlen(scan); i++)
		scan[i] = toupper(scan[i]);
	delimiter = scan;
	while (delimiter)
	{
		delimiter = strchr(scan, '/');
		if (strncmp(scan, "ALL", delimiter - scan) == 0)
			parsing->scans = PARSING_SCAN_SYN | PARSING_SCAN_NULL | PARSING_SCAN_FIN | PARSING_SCAN_XMAS | PARSING_SCAN_ACK | PARSING_SCAN_UDP;
		else if (strncmp(scan, "SYN", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_SYN;
		else if (strncmp(scan, "NULL", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_NULL;
		else if (strncmp(scan, "FIN", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_FIN;
		else if (strncmp(scan, "XMAS", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_XMAS;
		else if (strncmp(scan, "ACK", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_ACK;
		else if (strncmp(scan, "UDP", delimiter - scan) == 0)
			parsing->scans |= PARSING_SCAN_UDP;
		else
			return (-1);
		if (delimiter != NULL)
			scan = delimiter + 1;
	}
	return(0);
}


int parse_ip_file(t_parsing *parsing, char *file)
{
	char	*line;
    size_t	line_len;
    ssize_t	read;

	parsing->ip_file = fopen(file, "r");
	if (parsing->ip_file == NULL)
	{
		perror("open");
		clean_parsing(parsing);
		exit(1);
	}
	line = NULL;
	line_len = 0;
    while ((read = getline(&line, &line_len, parsing->ip_file)) != -1)
	{
		if (line[read - 1] == '\n')
			line[read - 1] = '\0';
		if (line[0] == '\0')
			continue ;
		int ip = resolve_hostname(line);
		if (ip == -1)
		{
			fprintf(stderr, "Can't resolve hostname: %s\n", line);
			free(line);
			clean_parsing(parsing);
			exit(1);
		}
		add_ip(parsing, (in_addr_t)ip);
    }
	free(line);
	fclose(parsing->ip_file);
	parsing->ip_file = NULL;
	return (0);
}

int check_and_get_port_count(char *port)
{
	int		port_int;
	int		nb_port;
	char	*separator;
	int		tmp_port_range;

	nb_port = 0;
	for (size_t i = 0; i < strlen(port); i++)
	{
		if (!isdigit(port[i]) && port[i] != '-' && port[i] != ',')
			return (-1);
		if (port[i] == '-' || port[i] == ',')
		{
			if (i == 0 || i == strlen(port) - 1)
				return (-1);
			if (!isdigit(port[i - 1]) || !isdigit(port[i + 1]))
				return (-1);
		}
		if (i == 0 || (i > 0 && (port[i - 1] == ',' || port[i - 1] == '-')))
		{
			port_int = strtol(&port[i], &separator, 10);
			if (port_int < 0 || port_int > 65535)
				return (-1);
			if (i != 0 && port[i - 1] == '-')
			{
				if (port_int == tmp_port_range)
				{
					if (*separator != '\0')
						nb_port++;
				}
				else if (port_int > tmp_port_range)
					nb_port += port_int - tmp_port_range;
				else
					return (-1);
			}
			if (*separator == '-')
				tmp_port_range = port_int;
			else if (*separator == ',' || *separator == '\0')
				nb_port++;
		}
	}
	return (nb_port);
}

int parse_ports(t_parsing *parsing, char *port)
{
	int		port_int;
	char	*separator;
	int		tmp_port_range;
	int		nb_ports;
	int		nb_ports_without_duplicates;
	size_t	i;
	size_t	j;

	nb_ports = check_and_get_port_count(port);
	if (nb_ports == -1)
		return (-1);
	parsing->size_of_ports_array = nb_ports;
	parsing->ports = malloc(sizeof(int) * parsing->size_of_ports_array);
	if (!parsing->ports)
	{
		perror("malloc");
		clean_parsing(parsing);
		exit(1);
	}
	memset(parsing->ports, -1, sizeof(int) * parsing->size_of_ports_array);
	j = 0;
	tmp_port_range = 0;
	for (i = 0; i < strlen(port); i++)
	{
		if (i == 0 || (i > 0 && (port[i - 1] == ',' || port[i - 1] == '-')))
		{
			port_int = strtol(&port[i], &separator, 10);
			if (i != 0 && port[i - 1] == '-')
			{
				while (tmp_port_range < port_int)
				{
					parsing->ports[j] = tmp_port_range;
					tmp_port_range++;
					j++;
				}
			}
			if (*separator == '-')
				tmp_port_range = port_int;
			else if (*separator == ',' || *separator == '\0')
			{
				parsing->ports[j] = port_int;
				j++;
			}
		}
	}

	// Remove duplicate
	i = 0;
	nb_ports_without_duplicates = parsing->size_of_ports_array;
	while (i < parsing->size_of_ports_array)
	{
		j = 0;
		while (j < parsing->size_of_ports_array)
		{
			if (parsing->ports[i] == parsing->ports[j] && i != j)
			{
				parsing->ports[j] = -1;
				nb_ports_without_duplicates--;
			}
			j++;
		}
		i++;
	}
	parsing->nb_ports = nb_ports_without_duplicates;
	if (nb_ports_without_duplicates > MAX_NUMBER_OF_PORT_TO_SCAN)
	{
		fprintf(stderr, "To many port to scan!\nMax 1024\n");
		return (-1);
	}
	sort_ports(parsing->ports, parsing->size_of_ports_array);
	return (0);
}

void create_tasks_list(t_nmap *nmap, t_parsing *parsing)
{
	t_ip_linked_list	*list;
	t_ip_linked_list	*next;
	int					nb_tasks;
	int					task_index;

	nb_tasks = 0;
	list = parsing->ip_list;
	while (list)
	{
		next = list->next;
			for (int j = 0; j < 6; j++)
			{
				if (parsing->scans & (1 << j))
				{
					nb_tasks++;
				}
			}
		list = next;
	}
	nb_tasks *= parsing->nb_ports;
	nmap->nb_tasks = nb_tasks;
	nmap->task_list = malloc(sizeof(t_task) * nb_tasks);
	if (!nmap->task_list)
	{
		perror("malloc");
		clean_parsing(parsing);
		exit(1);
	}
	task_index = 0;
	list = parsing->ip_list;
	while (list)
	{
		next = list->next;
		for (size_t i = 0; i < parsing->size_of_ports_array; i++)
		{
			if (parsing->ports[i] != -1)
			{
				for (int j = 0; j < 6; j++)
				{
					if (parsing->scans & (1 << j))
					{
						nmap->task_list[task_index].ip = list->ip;
						nmap->task_list[task_index].port = parsing->ports[i];
						nmap->task_list[task_index].scan = (enum e_scan)j;
						nmap->task_list[task_index].status = PENDING;
						nmap->task_list[task_index].result = UNKNOWN;
						nmap->task_list[task_index].taken = false;
						task_index++;
					}
				}
			}
		}
		list = next;
	}
}

void populate_with_default_value(t_parsing *parsing)
{
	int default_port_range;
	if (!parsing->scans)
		parsing->scans |= PARSING_SCAN_SYN | PARSING_SCAN_NULL | PARSING_SCAN_FIN | PARSING_SCAN_XMAS | PARSING_SCAN_ACK | PARSING_SCAN_UDP;
	if (parsing->nb_ports == 0)
	{

		default_port_range = 1024;
		parsing->ports = malloc(sizeof(int) * default_port_range);
		if (!parsing->ports)
		{
			perror("malloc");
			clean_parsing(parsing);
			exit(1);
		}
		for (int i = 0; i < default_port_range; i++)
			parsing->ports[i] = i + 1;
		parsing->nb_ports = default_port_range;
		parsing->size_of_ports_array = default_port_range;

	}
}

int parsing(t_nmap *nmap, int argc, char **argv)
{
	t_parsing	parsing;
	int			opt;

    static struct option long_options[] = {
    {"help", no_argument, NULL, 'h'},
    {"ports", required_argument, NULL, 'p'},
    {"ip", required_argument, NULL, 256},
    {"file", required_argument, NULL, 'f'},
    {"speedup", required_argument, NULL, 't'},
    {"scan", required_argument, NULL, 's'},
    {NULL, 0, NULL, 0}
    };

	memset(&parsing, 0, sizeof(t_parsing));
	if (argc < 2)
	{
		printf("Usage: %s [OPTION] <target>\n", argv[0]);
		return (-1);
	}
	
    while ((opt = getopt_long(argc, argv, "hp:f:t:s:", long_options, NULL)) != -1)
    {
        switch (opt) {
            case 'h': // helper
			{
				display_help();
				clean_parsing(&parsing);
                return (1);
			}
            case 'p': // ports
			{
				if (parsing.nb_ports != 0)
				{
					fprintf(stderr, "%s: Port option already set, separate multiple ranges with commas.\n", argv[0]);
					clean_parsing(&parsing);
					return (-1);
				}
				if (parse_ports(&parsing, optarg) == -1)
				{
					fprintf(stderr, "%s: Port : invalid value : %s\n", argv[0], optarg);
					clean_parsing(&parsing);
					return (-1);
				}
                break;
			}
            case 256: // ip
			{
				struct sockaddr_in sa;
				int result = inet_pton(AF_INET, optarg, &(sa.sin_addr));
				if (result != 1)
				{
					fprintf(stderr, "%s: Invalid IP address: %s\n", argv[0], optarg);
					clean_parsing(&parsing);
					return (-1);
				}
				add_ip(&parsing, inet_addr(optarg));
                break;
			}
            case 'f': // file
                if (access(optarg, F_OK) == -1)
				{
					fprintf(stderr, "%s: File '%s' does not exist!\n", argv[0], optarg);
					clean_parsing(&parsing);
					return (-1);
				}
				parse_ip_file(&parsing, optarg);
                break;
            case 't': // thread
			{
			    char	*error_ptr;
				long option_value = strtol(optarg, &error_ptr, 10);
				if (*error_ptr != '\0')
				{
					fprintf(stderr, "Invalid thread number: %s\n", optarg);
					clean_parsing(&parsing);
					return (-1);
				}
                if (option_value <= 0 || option_value > MAX_THREADS)
                {
                    fprintf(stderr, "%s: Invalid thread number: %s\n", argv[0], optarg);
					fprintf(stderr, "%s: Thread number must be between 0 and %d\n", argv[0], MAX_THREADS);
					clean_parsing(&parsing);
                    return (-1);
                }
				nmap->nb_threads = option_value;
                break;
			}
            case 's': // scan
			{
                if (parse_scan_type(&parsing, optarg) == -1)
				{
					fprintf(stderr, "%s: Invalid scan type: %s\n", argv[0], optarg);
					clean_parsing(&parsing);
					return (-1);
				}
                break;
			}
        }
    }
	// get hostname if one given
	if (optind < argc)
	{
		int ip = resolve_hostname(argv[optind]);
		if (ip == -1)
		{
			fprintf(stderr, "%s: Can't resolve hostname: %s\n", argv[0], argv[optind]);
			clean_parsing(&parsing);
			return (-1);
		}
		add_ip(&parsing, ip);
	}
	populate_with_default_value(&parsing);
	if (parsing.ip_list == NULL)
	{
		fprintf(stderr, "%s: Missing required options\n", argv[0]);
		fprintf(stderr, "Use option \"-h\" to have more info\n");
		clean_parsing(&parsing);
		return (-1);
	}
	create_tasks_list(nmap, &parsing);
	print_summary(nmap, &parsing);
	clean_parsing(&parsing);
	return (0);
}