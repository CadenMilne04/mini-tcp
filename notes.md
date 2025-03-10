# cs1652 project 2 notes

## files to edit:

1. `/core/tcp.c`
2. `/core/tcp_connection.h`

## containers used

1. `.petlib/petnet_ringbuffer.[ch]`

## workflow

As you work through the project, we recommend you use a simple TCP application (e.g. the
listen_server), and iteratively add functionality to the TCP layer until the application is able to run
successfully to completion. Eventually, you should be able to connect to the TCP listen server using the
nc command from another terminal on the host. Assuming the default configuration, you would use the
command:

## important misc.

- The only time you should need to free a packet is if the function ipv4_pkt_tx() fails for some reason.
