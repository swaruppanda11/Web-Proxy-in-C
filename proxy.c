#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <signal.h>
#include <pthread.h>
#include <time.h>
#include <openssl/md5.h>
#include <dirent.h>
#include <errno.h>

#define MAX_BUFFER 8192
#define MAX_URL 2048
#define CACHE_DIR "./cache"
#define BLOCKLIST_FILE "./blocklist"

/* Global variables */
int timeout_seconds = 0;
int server_fd_global;
pthread_mutex_t cache_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Struct to pass to thread handler */
typedef struct {
    int client_fd;
} thread_args_t;

/* Struct for prefetch thread */
typedef struct {
    char **urls;
    int count;
} prefetch_args_t;

/* Function prototypes */
void *handle_client(void *args);
int parse_url(const char *url, char *host, char *path, int *port);
int is_valid_request(const char *request);
int is_blocked(const char *host);
int forward_to_server(int client_fd, const char *host, int port, const char *path, const char *request, const char *url);
void md5_hash(const char *str, char *output);
int check_cache(const char *url, char *cache_file);
void save_to_cache(const char *url, const char *data, size_t len);
void signal_handler(int sig);
int is_dynamic_content(const char *url);
int extract_links(const char *html, size_t html_len, const char *base_url, char ***links_out);
void *prefetch_links_thread(void *args);
void prefetch_url(const char *url);

int main(int argc, char *argv[]) {
    int client_fd;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len;
    pthread_t thread_id;
    thread_args_t *args;

    /* Check command line arguments */
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <port> [timeout]\n", argv[0]);
        exit(1);
    }

    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port number\n");
        exit(1);
    }

    /* Get timeout if specified */
    if (argc >= 3) {
        timeout_seconds = atoi(argv[2]);
        printf("Cache timeout set to %d seconds\n", timeout_seconds);
    }

    /* Create cache directory if it doesn't exist */
    struct stat st = {0};
    if (stat(CACHE_DIR, &st) == -1) {
        mkdir(CACHE_DIR, 0700);
    }

    /* Handle Ctrl+C gracefully */
    signal(SIGINT, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    /* Create server socket */
    server_fd_global = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd_global < 0) {
        perror("socket");
        exit(1);
    }

    /* Set socket options to allow reuse */
    int opt = 1;
    if (setsockopt(server_fd_global, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        exit(1);
    }

    /* Bind socket to port */
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    server_addr.sin_port = htons(port);

    if (bind(server_fd_global, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        exit(1);
    }

    /* Listen for incoming connections */
    if (listen(server_fd_global, 5) < 0) {
        perror("listen");
        exit(1);
    }

    printf("Proxy listening on port %d\n", port);

    /* Accept incoming connections */
    while (1) {
        client_len = sizeof(client_addr);
        client_fd = accept(server_fd_global, (struct sockaddr *)&client_addr, &client_len);

        if (client_fd < 0) {
            perror("accept");
            continue;
        }

        /* Create thread to handle client */
        args = malloc(sizeof(thread_args_t));
        if (args == NULL) {
            fprintf(stderr, "malloc failed\n");
            close(client_fd);
            continue;
        }

        args->client_fd = client_fd;
        if (pthread_create(&thread_id, NULL, handle_client, args) != 0) {
            perror("pthread_create");
            free(args);
            close(client_fd);
            continue;
        }

        /* Detach thread so resources are freed automatically */
        pthread_detach(thread_id);
    }

    close(server_fd_global);
    return 0;
}

/**
 * Handle individual client connections
 */
void *handle_client(void *arg) {
    thread_args_t *args = (thread_args_t *)arg;
    int client_fd = args->client_fd;
    free(args);

    char buffer[MAX_BUFFER];
    char host[256];
    char path[MAX_URL];
    char url[MAX_URL];
    int port;
    int n;

    /* Read HTTP request from client */
    memset(buffer, 0, MAX_BUFFER);
    n = recv(client_fd, buffer, MAX_BUFFER - 1, 0);

    if (n < 0) {
        perror("recv");
        close(client_fd);
        pthread_exit(NULL);
    }

    if (n == 0) {
        close(client_fd);
        pthread_exit(NULL);
    }

    /* Validate request */
    if (!is_valid_request(buffer)) {
        const char *error = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
        send(client_fd, error, strlen(error), 0);
        close(client_fd);
        pthread_exit(NULL);
    }

    /* Parse URL from request */
    char method[10], version[20];
    sscanf(buffer, "%s %s %s", method, url, version);

    /* Parse URL into host, port, and path */
    if (parse_url(url, host, path, &port) < 0) {
        const char *error = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
        send(client_fd, error, strlen(error), 0);
        close(client_fd);
        pthread_exit(NULL);
    }

    /* Check if host is blocked */
    if (is_blocked(host)) {
        const char *error = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden";
        send(client_fd, error, strlen(error), 0);
        close(client_fd);
        pthread_exit(NULL);
    }

    /* Verify hostname exists */
    struct hostent *he = gethostbyname(host);
    if (he == NULL) {
        const char *error = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found";
        send(client_fd, error, strlen(error), 0);
        close(client_fd);
        pthread_exit(NULL);
    }

    /* Check cache if timeout is set and content is not dynamic */
    if (timeout_seconds > 0 && !is_dynamic_content(url)) {
        char cache_file[512];
        printf("Checking cache for URL: %s\n", url);
        
        /* First check for valid (non-expired) cache */
        if (check_cache(url, cache_file)) {
            /* Serve from cache */
            FILE *fp = fopen(cache_file, "rb");
            if (fp != NULL) {
                char cache_buffer[MAX_BUFFER];
                size_t bytes;
                while ((bytes = fread(cache_buffer, 1, MAX_BUFFER, fp)) > 0) {
                    send(client_fd, cache_buffer, bytes, 0);
                }
                fclose(fp);
                printf("Served from cache: %s\n", url);
                close(client_fd);
                pthread_exit(NULL);
            } else {
                printf("Cache file exists but cannot open: %s\n", cache_file);
            }
        } else {
            /* Cache miss or expired - will try origin below, but remember cache file location */
            printf("Cache MISS or EXPIRED for: %s\n", url);
        }
    } else {
        printf("Caching disabled or dynamic content for: %s (timeout=%d, dynamic=%d)\n", 
               url, timeout_seconds, is_dynamic_content(url));
    }

    /* Try to forward to server */
    int forward_result = forward_to_server(client_fd, host, port, path, buffer, url);
    
    /* If forwarding failed and we have expired cache, serve stale cache */
    if (forward_result < 0 && timeout_seconds > 0 && !is_dynamic_content(url)) {
        char hash[33];
        md5_hash(url, hash);
        char full_path[512];
        snprintf(full_path, sizeof(full_path), "%s/%s", CACHE_DIR, hash);
        
        struct stat st;
        if (stat(full_path, &st) == 0) {
            /* We have a cached file (even if expired) - serve it */
            FILE *fp = fopen(full_path, "rb");
            if (fp != NULL) {
                char cache_buffer[MAX_BUFFER];
                size_t bytes;
                while ((bytes = fread(cache_buffer, 1, MAX_BUFFER, fp)) > 0) {
                    send(client_fd, cache_buffer, bytes, 0);
                }
                fclose(fp);
                printf("Served STALE cache (origin unreachable): %s\n", url);
                close(client_fd);
                pthread_exit(NULL);
            }
        }
    }
    
    /* If we got here and forward failed, send 504 error */
    if (forward_result < 0) {
        const char *error = "HTTP/1.1 504 Gateway Timeout\r\n"
                           "Content-Length: 17\r\n"
                           "\r\n"
                           "Gateway Timeout\r\n";
        send(client_fd, error, strlen(error), 0);
    }
    
    printf("Forwarded request for: %s\n", url);

    close(client_fd);
    pthread_exit(NULL);
}

/**
 * Parse HTTP request to check if it's valid
 */
int is_valid_request(const char *request) {
    char method[10];
    
    sscanf(request, "%s", method);

    /* Only support GET */
    if (strcmp(method, "GET") != 0) {
        return 0;
    }

    return 1;
}

/**
 * Check if host is in blocklist
 */
int is_blocked(const char *host) {
    FILE *fp = fopen(BLOCKLIST_FILE, "r");
    if (fp == NULL) {
        return 0; /* No blocklist file, allow all */
    }

    /* Also try to resolve host to IP for IP-based blocking */
    struct hostent *he = gethostbyname(host);
    char host_ip[INET_ADDRSTRLEN] = {0};
    if (he != NULL && he->h_addr_list[0] != NULL) {
        inet_ntop(AF_INET, he->h_addr_list[0], host_ip, sizeof(host_ip));
    }

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        /* Remove newline and carriage return */
        line[strcspn(line, "\r\n")] = 0;
        
        if (strlen(line) == 0 || line[0] == '#') {
            continue; /* Skip empty lines and comments */
        }

        /* Check exact hostname match */
        if (strcmp(line, host) == 0) {
            fclose(fp);
            printf("Blocked by hostname: %s\n", host);
            return 1;
        }

        /* Check if blocked entry is an IP and matches host's IP */
        if (strlen(host_ip) > 0 && strcmp(line, host_ip) == 0) {
            fclose(fp);
            printf("Blocked by IP: %s resolves to %s\n", host, host_ip);
            return 1;
        }
    }

    fclose(fp);
    return 0; /* Host not blocked */
}

/**
 * Check if URL contains dynamic content (has query parameters)
 */
int is_dynamic_content(const char *url) {
    return strchr(url, '?') != NULL;
}

/**
 * Parse URL into host, path, and port
 */
int parse_url(const char *url, char *host, char *path, int *port) {
    char temp_url[MAX_URL];
    strncpy(temp_url, url, MAX_URL - 1);
    temp_url[MAX_URL - 1] = '\0';

    char *start = temp_url;
    
    /* Skip "http://" if present */
    if (strncmp(start, "http://", 7) == 0) {
        start += 7;
    }

    /* Find where host ends */
    char *slash = strchr(start, '/');
    char *colon = strchr(start, ':');

    int host_len;
    
    if (colon != NULL && (slash == NULL || colon < slash)) {
        /* Port specified */
        host_len = colon - start;
        strncpy(host, start, host_len);
        host[host_len] = '\0';

        *port = atoi(colon + 1);
        
        if (slash != NULL) {
            strncpy(path, slash, MAX_URL - 1);
        } else {
            strcpy(path, "/");
        }
    } else if (slash != NULL) {
        /* No port */
        host_len = slash - start;
        strncpy(host, start, host_len);
        host[host_len] = '\0';
        *port = 80;

        strncpy(path, slash, MAX_URL - 1);
    } else {
        /* Just host */
        strcpy(host, start);
        *port = 80;
        strcpy(path, "/");
    }

    path[MAX_URL - 1] = '\0';

    if (strlen(host) == 0) {
        return -1;
    }

    return 0;
}

/**
 * Generate MD5 hash of a string
 */
void md5_hash(const char *str, char *output) {
    unsigned char digest[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)str, strlen(str), digest);

    for (int i = 0; i < MD5_DIGEST_LENGTH; i++) {
        sprintf(&output[i*2], "%02x", (unsigned int)digest[i]);
    }
}

/**
 * Check if URL is in cache and not expired
 */
int check_cache(const char *url, char *cache_file) {
    char hash[33];
    md5_hash(url, hash);
    
    sprintf(cache_file, "%s/%s", CACHE_DIR, hash);

    struct stat st;
    if (stat(cache_file, &st) == 0) {
        /* Check if cache is expired */
        time_t now = time(NULL);
        time_t age = now - st.st_mtime;
        if (age <= timeout_seconds) {  /* Changed from < to <= */
            printf("Cache HIT for %s (age: %ld sec)\n", url, (long)age);
            return 1; /* Cache valid */
        } else {
            printf("Cache EXPIRED for %s (age: %ld sec, ttl: %d sec)\n", 
                   url, (long)age, timeout_seconds);
        }
    } else {
        printf("Cache MISS for %s (file: %s)\n", url, cache_file);
    }

    return 0; /* Cache miss or expired */
}

/**
 * Save response to cache
 */
void save_to_cache(const char *url, const char *data, size_t len) {
    if (timeout_seconds <= 0 || is_dynamic_content(url)) {
        printf("Not caching (timeout=%d, dynamic=%d): %s\n", 
               timeout_seconds, is_dynamic_content(url), url);
        return; /* Caching disabled or dynamic content */
    }

    pthread_mutex_lock(&cache_mutex);

    char hash[33];
    md5_hash(url, hash);

    char cache_file[512];
    sprintf(cache_file, "%s/%s", CACHE_DIR, hash);

    FILE *fp = fopen(cache_file, "wb");
    if (fp != NULL) {
        size_t written = fwrite(data, 1, len, fp);
        fclose(fp);
        printf("Cached %zu bytes to %s for URL: %s\n", written, cache_file, url);
    } else {
        printf("Failed to create cache file: %s\n", cache_file);
    }

    pthread_mutex_unlock(&cache_mutex);
}

/**
 * Forward HTTP request to server and relay response
 */
int forward_to_server(int client_fd, const char *host, int port, const char *path, const char *request, const char *url) {
    int server_fd;
    struct sockaddr_in server_addr;
    struct hostent *he;
    char buffer[MAX_BUFFER];
    char *cache_buffer = NULL;
    size_t cache_size = 0;
    size_t cache_capacity = 0;
    int n;

    printf("Forward request: host=%s, port=%d, path=%s, url=%s\n", host, port, path, url);

    /* Resolve hostname */
    he = gethostbyname(host);
    if (he == NULL) {
        return -1;
    }

    /* Create socket */
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return -1;
    }

    /* Connect to server */
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    memcpy(&server_addr.sin_addr, he->h_addr, he->h_length);

    if (connect(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect");
        close(server_fd);
        return -1;  /* Let caller decide how to handle (maybe serve stale cache) */
    }

    /* Reconstruct HTTP request with proper headers */
    char new_request[MAX_BUFFER];
    snprintf(new_request, sizeof(new_request),
             "GET %s HTTP/1.0\r\n"
             "Host: %s\r\n"
             "Connection: close\r\n"
             "\r\n",
             path, host);

    /* Send request */
    if (send(server_fd, new_request, strlen(new_request), 0) < 0) {
        perror("send");
        close(server_fd);
        return -1;
    }

    /* Prepare cache buffer if caching is enabled */
    int should_cache = (timeout_seconds > 0 && !is_dynamic_content(url));
    printf("Caching decision: timeout=%d, dynamic=%d, should_cache=%d\n", 
           timeout_seconds, is_dynamic_content(url), should_cache);
    if (should_cache) {
        cache_capacity = MAX_BUFFER * 10;
        cache_buffer = malloc(cache_capacity);
        if (cache_buffer == NULL) {
            printf("Failed to allocate cache buffer\n");
            should_cache = 0;
        }
    }

    /* Relay response and cache if needed */
    while ((n = recv(server_fd, buffer, MAX_BUFFER, 0)) > 0) {
        /* Send to client */
        if (send(client_fd, buffer, n, 0) < 0) {
            perror("send");
            break;
        }

        /* Store in cache buffer */
        if (should_cache && cache_buffer != NULL) {
            if (cache_size + n > cache_capacity) {
                cache_capacity *= 2;
                char *new_buf = realloc(cache_buffer, cache_capacity);
                if (new_buf == NULL) {
                    should_cache = 0;
                    free(cache_buffer);
                    cache_buffer = NULL;
                } else {
                    cache_buffer = new_buf;
                }
            }
            if (should_cache) {
                memcpy(cache_buffer + cache_size, buffer, n);
                cache_size += n;
            }
        }
    }

    /* Save to cache */
    if (should_cache && cache_buffer != NULL && cache_size > 0) {
        save_to_cache(url, cache_buffer, cache_size);
        
        /* Link prefetching: extract and prefetch links in background */
        char **links = NULL;
        int link_count = extract_links(cache_buffer, cache_size, url, &links);
        
        if (link_count > 0 && links != NULL) {
            printf("Found %d links to prefetch from %s\n", link_count, url);
            
            /* Create prefetch thread */
            prefetch_args_t *pfargs = malloc(sizeof(prefetch_args_t));
            if (pfargs != NULL) {
                pfargs->urls = links;
                pfargs->count = link_count;
                
                pthread_t prefetch_thread;
                if (pthread_create(&prefetch_thread, NULL, prefetch_links_thread, pfargs) == 0) {
                    /* Detach thread so it runs in background */
                    pthread_detach(prefetch_thread);
                    printf("Prefetch thread started in background\n");
                } else {
                    /* Failed to create thread, clean up */
                    for (int i = 0; i < link_count; i++) {
                        free(links[i]);
                    }
                    free(links);
                    free(pfargs);
                }
            }
        }
    }

    if (cache_buffer != NULL) {
        free(cache_buffer);
    }

    close(server_fd);
    return 0;
}

/**
 * Extract HTTP links from HTML content
 * Returns the number of links found, and populates links_out with URLs
 */
int extract_links(const char *html, size_t html_len, const char *base_url, char ***links_out) {
    if (html == NULL || html_len == 0 || base_url == NULL) {
        return 0;
    }

    /* Skip HTTP headers if present */
    const char *body = html;
    const char *body_start = strstr(html, "\r\n\r\n");
    if (body_start != NULL) {
        body = body_start + 4;
        html_len = html_len - (body - html);
    }

    /* Allocate array for links */
    int max_links = 100;  /* Increased from 50 to 100 */
    char **links = malloc(sizeof(char*) * max_links);
    if (links == NULL) {
        return 0;
    }

    int count = 0;
    const char *ptr = body;
    const char *end = body + html_len;

    /* Parse base URL to get the host */
    char base_host[256];
    char base_path[MAX_URL];
    int base_port;
    parse_url(base_url, base_host, base_path, &base_port);

    /* Look for href=" or href=' - case insensitive search */
    while (ptr < end && count < max_links) {
        /* Search for "href" (case insensitive) */
        const char *href = ptr;
        int found = 0;
        
        while (href < end - 5) {
            if ((href[0] == 'h' || href[0] == 'H') &&
                (href[1] == 'r' || href[1] == 'R') &&
                (href[2] == 'e' || href[2] == 'E') &&
                (href[3] == 'f' || href[3] == 'F') &&
                href[4] == '=') {
                found = 1;
                break;
            }
            href++;
        }
        
        if (!found || href >= end) {
            break;
        }

        href += 5; /* Skip "href=" */
        
        /* Skip whitespace and quotes */
        while (href < end && (*href == ' ' || *href == '"' || *href == '\'')) {
            href++;
        }

        /* Find end of URL */
        const char *url_end = href;
        while (url_end < end && *url_end != ' ' && *url_end != '"' && 
               *url_end != '\'' && *url_end != '>' && *url_end != '\n') {
            url_end++;
        }

        int url_len = url_end - href;
        if (url_len > 0 && url_len < MAX_URL - 1) {
            char link[MAX_URL];
            strncpy(link, href, url_len);
            link[url_len] = '\0';

            /* Build full URL */
            char full_url[MAX_URL];
            
            if (strncmp(link, "http://", 7) == 0) {
                /* Already absolute URL */
                strncpy(full_url, link, MAX_URL - 1);
            } else if (link[0] == '/') {
                /* Absolute path */
                snprintf(full_url, MAX_URL, "http://%s%s", base_host, link);
            } else if (strncmp(link, "../", 3) == 0 || strncmp(link, "./", 2) == 0) {
                /* Relative path - skip for simplicity */
                ptr = url_end;
                continue;
            } else {
                /* Relative to current page */
                char *last_slash = strrchr(base_path, '/');
                if (last_slash != NULL) {
                    int path_len = last_slash - base_path + 1;
                    char dir[MAX_URL];
                    strncpy(dir, base_path, path_len);
                    dir[path_len] = '\0';
                    snprintf(full_url, MAX_URL, "http://%s%s%s", base_host, dir, link);
                } else {
                    snprintf(full_url, MAX_URL, "http://%s/%s", base_host, link);
                }
            }

            full_url[MAX_URL - 1] = '\0';

            /* Only prefetch HTTP URLs (not mailto:, javascript:, etc.) */
            if (strncmp(full_url, "http://", 7) == 0 && !is_dynamic_content(full_url)) {
                /* Check if already in list */
                int duplicate = 0;
                for (int i = 0; i < count; i++) {
                    if (strcmp(links[i], full_url) == 0) {
                        duplicate = 1;
                        break;
                    }
                }

                if (!duplicate) {
                    links[count] = strdup(full_url);
                    if (links[count] != NULL) {
                        count++;
                    }
                }
            }
        }

        ptr = url_end;
    }

    if (count > 0) {
        *links_out = links;
        return count;
    } else {
        free(links);
        return 0;
    }
}

/**
 * Prefetch a single URL
 */
void prefetch_url(const char *url) {
    if (url == NULL || is_dynamic_content(url)) {
        return;
    }

    /* Check if already cached */
    char cache_file[512];
    if (check_cache(url, cache_file)) {
        printf("Prefetch: already cached: %s\n", url);
        return;
    }

    /* Parse URL */
    char host[256];
    char path[MAX_URL];
    int port;
    
    if (parse_url(url, host, path, &port) < 0) {
        return;
    }

    /* Check if blocked */
    if (is_blocked(host)) {
        printf("Prefetch: blocked: %s\n", url);
        return;
    }

    /* Resolve hostname */
    struct hostent *he = gethostbyname(host);
    if (he == NULL) {
        printf("Prefetch: cannot resolve: %s\n", url);
        return;
    }

    /* Create socket */
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return;
    }

    /* Connect to server */
    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    memcpy(&server_addr.sin_addr, he->h_addr, he->h_length);

    /* Set timeout for prefetch */
    struct timeval tv;
    tv.tv_sec = 10;  /* Increased from 5 to 10 seconds */
    tv.tv_usec = 0;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        printf("Prefetch: connect failed for %s: %s\n", url, strerror(errno));
        close(sock);
        return;
    }

    /* Send request */
    char request[MAX_BUFFER];
    snprintf(request, sizeof(request),
             "GET %s HTTP/1.0\r\n"
             "Host: %s\r\n"
             "Connection: close\r\n"
             "\r\n",
             path, host);

    if (send(sock, request, strlen(request), 0) < 0) {
        close(sock);
        return;
    }

    /* Receive response and cache it */
    char *buffer = malloc(MAX_BUFFER * 10);
    if (buffer == NULL) {
        close(sock);
        return;
    }

    size_t total = 0;
    size_t capacity = MAX_BUFFER * 10;
    int n;

    while ((n = recv(sock, buffer + total, MAX_BUFFER, 0)) > 0) {
        total += n;
        if (total + MAX_BUFFER > capacity) {
            capacity *= 2;
            char *new_buf = realloc(buffer, capacity);
            if (new_buf == NULL) {
                free(buffer);
                close(sock);
                return;
            }
            buffer = new_buf;
        }
    }

    if (total > 0) {
        save_to_cache(url, buffer, total);
        printf("Prefetch: cached %zu bytes: %s\n", total, url);
    }

    free(buffer);
    close(sock);
}

/**
 * Thread function to prefetch multiple links
 */
void *prefetch_links_thread(void *args) {
    prefetch_args_t *pfargs = (prefetch_args_t *)args;
    
    if (pfargs == NULL || pfargs->urls == NULL) {
        return NULL;
    }

    printf("Prefetch thread: starting to prefetch %d links\n", pfargs->count);

    for (int i = 0; i < pfargs->count; i++) {
        if (pfargs->urls[i] != NULL) {
            prefetch_url(pfargs->urls[i]);
            free(pfargs->urls[i]);
            
            /* Delay to avoid rate limiting */
            usleep(50000);  /* 50ms delay */
        }
    }

    free(pfargs->urls);
    free(pfargs);
    
    printf("Prefetch thread: completed\n");
    return NULL;
}

/**
 * Signal handler for graceful shutdown
 */
void signal_handler(int sig) {
    if (sig == SIGINT) {
        printf("\nShutting down proxy server...\n");
        close(server_fd_global);
        exit(0);
    }
}