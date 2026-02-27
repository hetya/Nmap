#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>
#include <errno.h>
#include "ft_nmap.h"

void start_threads(t_nmap *nmap) {
    // Create the scanning threads
    for (int i = 0 ; i < nmap->nb_threads ; i++) {
        if (pthread_create(&nmap->threads[i], NULL,  thread_routine, (void*)nmap)) {
            cleanup(nmap);
            fprintf(THREAD_CREATE_ERR);
            exit(1);
        }
    }
}

void get_local_variables(int * r, int * w, int * done, t_nmap * nmap) {
    pthread_mutex_lock(&nmap->lock_rcv_buf_r);
    *r = nmap->rcv_buf_r;
    pthread_mutex_unlock(&nmap->lock_rcv_buf_r);
    pthread_mutex_lock(&nmap->lock_rcv_buf_w);
    *w = nmap->rcv_buf_w;
    pthread_mutex_unlock(&nmap->lock_rcv_buf_w);
    pthread_mutex_lock(&nmap->lock_nb_tasks_done);
    *done = nmap->nb_tasks_done;
    pthread_mutex_unlock(&nmap->lock_nb_tasks_done);
}

void * thread_routine (void * data) {
    int local_rcv_buf_r;
    int local_rcv_buf_w;
    int local_nb_tasks_done;
    bool local_thread_stop = false;
    t_nmap * nmap = (t_nmap *)data;

    // Get local copies of global indexes
    get_local_variables(&local_rcv_buf_r, &local_rcv_buf_w, &local_nb_tasks_done, nmap);
    while (local_nb_tasks_done < nmap->nb_tasks && !local_thread_stop) {
        pthread_mutex_lock(&nmap->lock_rcv_buf_r);
        if (local_rcv_buf_r >= local_rcv_buf_w) {
            pthread_mutex_unlock(&nmap->lock_rcv_buf_r);
            // If the buffer doesn't have a packet available, unlock mutex and wait 1 ms
            usleep(1000);
            get_local_variables(&local_rcv_buf_r, &local_rcv_buf_w, &local_nb_tasks_done, nmap);
            // Check if the thread should stop
            pthread_mutex_lock(&nmap->lock_thread_stop);
            local_thread_stop = nmap->thread_stop;
            pthread_mutex_unlock(&nmap->lock_thread_stop);
            continue;
        }
        nmap->rcv_buf_r++;
        pthread_mutex_unlock(&nmap->lock_rcv_buf_r);
        execute_scan(local_rcv_buf_r, nmap);
        get_local_variables(&local_rcv_buf_r, &local_rcv_buf_w, &local_nb_tasks_done, nmap);
        // Check if the thread should stop
        pthread_mutex_lock(&nmap->lock_thread_stop);
        local_thread_stop = nmap->thread_stop;
        pthread_mutex_unlock(&nmap->lock_thread_stop);
    }
    pthread_exit(NULL);
}