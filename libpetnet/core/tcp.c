/*
 * Copyright (c) 2020, Jack Lange <jacklange@cs.pitt.edu>
 * All rights reserved.
 *
 * This is free software.  You are permitted to use,
 * redistribute, and modify it as specified in the file "PETLAB_LICENSE".
 */

#include <string.h>
#include <errno.h>

#include <petnet.h>

#include <petlib/pet_util.h>
#include <petlib/pet_log.h>
#include <petlib/pet_hashtable.h>
#include <petlib/pet_json.h>

#include <util/ip_address.h>
#include <util/inet.h>
#include <util/checksum.h>

#include "ethernet.h"
#include "ipv4.h"
#include "tcp.h"
#include "tcp_connection.h"
#include "packet.h"
#include "socket.h"
#include "udp_endpoint.h"


extern int petnet_errno;

struct tcp_state {
	struct tcp_con_map * con_map;
};


static inline struct tcp_raw_hdr *
__get_tcp_hdr(struct packet * pkt)
{
	struct tcp_raw_hdr * tcp_hdr = pkt->layer_2_hdr + pkt->layer_2_hdr_len + pkt->layer_3_hdr_len;

	pkt->layer_4_type	 = TCP_PKT;
	pkt->layer_4_hdr	 = tcp_hdr;
	pkt->layer_4_hdr_len = tcp_hdr->header_len * 4;

	return tcp_hdr;
}


static inline struct tcp_raw_hdr *
__make_tcp_hdr(struct packet * pkt,
			   uint32_t		   option_len)
{
	pkt->layer_4_type	 = TCP_PKT;
	pkt->layer_4_hdr	 = pet_malloc(sizeof(struct tcp_raw_hdr) + option_len);
	pkt->layer_4_hdr_len = sizeof(struct tcp_raw_hdr) + option_len;

	return (struct tcp_raw_hdr *)(pkt->layer_4_hdr);
}


static inline void *
__get_payload(struct packet * pkt)
{
	if (pkt->layer_3_type == IPV4_PKT) {
		struct ipv4_raw_hdr * ipv4_hdr = pkt->layer_3_hdr;

		pkt->payload	 = pkt->layer_4_hdr + pkt->layer_4_hdr_len;
		pkt->payload_len = ntohs(ipv4_hdr->total_len) - (pkt->layer_3_hdr_len + pkt->layer_4_hdr_len);

		return pkt->payload;
	} else {
		log_error("Unhandled layer 3 packet format\n");
		return NULL;
	}
}


static uint16_t 
__calculate_chksum(struct ipv4_addr    * local_addr,
                   struct ipv4_addr    * remote_addr,
                   struct packet       * pkt)
{
    struct ipv4_pseudo_hdr hdr;
    uint16_t checksum = 0;

    memset(&hdr, 0, sizeof(struct ipv4_pseudo_hdr));

    ipv4_addr_to_octets(local_addr,                     hdr.src_ip);
    ipv4_addr_to_octets(remote_addr,                    hdr.dst_ip);

    hdr.proto  = IPV4_PROTO_TCP;
    hdr.length = htons(pkt->layer_4_hdr_len + pkt->payload_len);

    checksum = calculate_checksum_begin(&hdr, sizeof(struct ipv4_pseudo_hdr) / 2);
    checksum = calculate_checksum_continue(checksum, pkt->layer_4_hdr, pkt->layer_4_hdr_len / 2);
    checksum = calculate_checksum_continue(checksum, pkt->payload,     pkt->payload_len     / 2);


    /* 
     * If there is an odd number of data bytes we have to include a 0-byte after the the last byte 
     */
    if ((pkt->payload_len % 2) != 0) {
        uint16_t tmp = *(uint8_t *)(pkt->payload + pkt->payload_len - 1);

        checksum = calculate_checksum_finalize(checksum, &tmp, 1);
    } else {
        checksum = calculate_checksum_finalize(checksum, NULL, 0);
    }

    return checksum;
}

pet_json_obj_t
tcp_hdr_to_json(struct tcp_raw_hdr * hdr)
{
	pet_json_obj_t hdr_json = PET_JSON_INVALID_OBJ;

	hdr_json = pet_json_new_obj("TCP Header");

	if (hdr_json == PET_JSON_INVALID_OBJ) {
		log_error("Could not create TCP Header JSON\n");
		goto err;
	}

	pet_json_add_u16(hdr_json, "src port", ntohs(hdr->src_port));
	pet_json_add_u16(hdr_json, "dst port", ntohs(hdr->dst_port));
	pet_json_add_u32(hdr_json, "seq num", ntohl(hdr->seq_num));
	pet_json_add_u32(hdr_json, "ack num", ntohl(hdr->ack_num));
	pet_json_add_u8(hdr_json, "header len", hdr->header_len * 4);
	pet_json_add_bool(hdr_json, "URG flag", hdr->flags.URG);
	pet_json_add_bool(hdr_json, "ACK flag", hdr->flags.ACK);
	pet_json_add_bool(hdr_json, "PSH flag", hdr->flags.PSH);
	pet_json_add_bool(hdr_json, "RST flag", hdr->flags.RST);
	pet_json_add_bool(hdr_json, "SYN flag", hdr->flags.SYN);
	pet_json_add_bool(hdr_json, "FIN flag", hdr->flags.FIN);
	pet_json_add_u16(hdr_json, "recv win", ntohs(hdr->recv_win));
	pet_json_add_u16(hdr_json, "checksum", ntohs(hdr->checksum));
	pet_json_add_u16(hdr_json, "urgent ptr", ntohs(hdr->urgent_ptr));


	return hdr_json;

err:
	if (hdr_json != PET_JSON_INVALID_OBJ)
		pet_json_free(hdr_json);

	return PET_JSON_INVALID_OBJ;
}


void print_tcp_header(struct tcp_raw_hdr * tcp_hdr)
{
	pet_json_obj_t hdr_json = PET_JSON_INVALID_OBJ;

	char * json_str = NULL;

	hdr_json = tcp_hdr_to_json(tcp_hdr);

	if (hdr_json == PET_JSON_INVALID_OBJ) {
		log_error("Could not serialize TCP Header to JSON\n");
		return;
	}

	json_str = pet_json_serialize(hdr_json);

	pet_printf("\"TCP Header\": %s\n", json_str);

	pet_free(json_str);
	pet_json_free(hdr_json);

	return;
}


int tcp_listen(struct socket *	  sock,
			   struct ipv4_addr * local_addr,
			   uint16_t			  local_port)
{
	struct tcp_state * tcp_state = petnet_state->tcp_state;

    /* create a tcp connection with no remote for socket with state LISTENING */
    struct tcp_connection * con = create_ipv4_tcp_con(tcp_state->con_map, 
                                                      local_addr, local_addr, 
                                                      local_port, local_port);

    if (con == NULL) {
        log_error("Failed to create an ipv4 tcp con\n");
        goto err;
    }

    int ret;
    ret = add_sock_to_tcp_con(tcp_state->con_map, con, sock);
    
    if (ret == -1) {
        log_error("Failed to add the new socket to the new tcp con\n");
        goto err;
    }

    con->con_state = LISTEN;

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


int __create_syn_pkt(struct packet* new_pkt, struct ipv4_addr * local_addr,
                                       uint16_t			  local_port,
                                       struct ipv4_addr * remote_addr,
                                       uint16_t			  remote_port)
{
    struct tcp_raw_hdr  * new_tcp_hdr   = NULL;
    void                * buf           = NULL;
    size_t              len             = 0;

    new_tcp_hdr = __make_tcp_hdr(new_pkt, 0);

    new_tcp_hdr->dst_port  = htons(remote_port);
    new_tcp_hdr->src_port  = htons(local_port);

    /* TODO: Make the seq num random */
    new_tcp_hdr->seq_num   = htons(1000); // ISN(s) i think 0 is fine
    
    new_tcp_hdr->flags.SYN = 1;

    new_tcp_hdr->recv_win  = htons(1024);
    new_tcp_hdr->header_len = (sizeof(struct tcp_raw_hdr) + len) / 4;

    new_pkt->payload_len = len;
    new_pkt->payload     = pet_malloc(len);

    memcpy(new_pkt->payload, buf, new_pkt->payload_len);

    new_tcp_hdr->checksum  = 0;
    new_tcp_hdr->checksum = __calculate_chksum(local_addr, remote_addr, new_pkt);

    pet_printf("Outgoing SYN packet:\n");
    print_tcp_header(new_tcp_hdr);

    return 0;
}

/* create tcp_conncection in con_map, send a SYN */
int tcp_connect_ipv4(struct socket *	sock,
					 struct ipv4_addr * local_addr,
					 uint16_t			local_port,
					 struct ipv4_addr * remote_addr,
					 uint16_t			remote_port)
{
    /* create a new tcp_connection and add it to the con_map */
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    
    struct tcp_connection * con = create_ipv4_tcp_con(tcp_state->con_map, 
                                                      local_addr, remote_addr, 
                                                      local_port, remote_port);

    if (con == NULL) {
        log_error("Failed to create an ipv4 tcp con\n");
        goto err;
    }

    int ret;
    ret = add_sock_to_tcp_con(tcp_state->con_map, con, sock);
    
    if (ret == -1) {
        log_error("Failed to add the new socket to the new tcp con\n");
        goto err;
    }

    /* create a syn packet */
    struct packet       * syn_pkt       = NULL;
    syn_pkt = create_empty_packet(); 
    ret = __create_syn_pkt(syn_pkt, local_addr, local_port, remote_addr, remote_port);

    if (syn_pkt == NULL) {
        log_error("Failed to create syn_pkt\n");
        goto err;
    }

    /* send the syn packet */
    ret = ipv4_pkt_tx(syn_pkt, remote_addr);

    if (ret == -1) {
        log_error("Failed to send ipv4 packet\n");
        goto err;
    }

    /* update the connection state */
    con->con_state = SYN_SENT;
    con->seq_num = 1024;
    con->ack_num = 0;
    put_and_unlock_tcp_con(con);

	return 1;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


/* we want to read the data off the socket, then send a data packet with it */
int __send_data_pkt(struct tcp_connection *con)
{
    uint32_t capacity = 0;
    capacity = pet_socket_send_capacity(con->sock);
    if (capacity == 0){
        log_error("No data on the socket to send\n");
        goto err;
    }

    void *buf = pet_malloc(capacity * sizeof(void*) + 1);
    if (buf == NULL) {
        log_error("Failed to allocate a buffer for sending a packet\n");
        goto err;
    }

    int ret;
    ret = pet_socket_sending_data(con->sock, buf, capacity);
    if (ret == -1) {
        log_error("Failed to read the data off the socket\n");
        goto err;
    }

    /* create and send a new packet with the data read from the socket */
    pet_printf("Creating a data packet\n");
    struct packet       * new_pkt       = NULL;
    struct tcp_raw_hdr  * new_tcp_hdr   = NULL;

    new_pkt     = create_empty_packet();
    new_tcp_hdr = __make_tcp_hdr(new_pkt, 0);

    new_tcp_hdr->src_port  = htons(con->ipv4_tuple.local_port);
    new_tcp_hdr->dst_port  = htons(con->ipv4_tuple.remote_port);

    new_tcp_hdr->flags.ACK   = 1;
    new_tcp_hdr->flags.PSH   = 1;
    new_tcp_hdr->seq_num   = htonl(con->seq_num); //prev seq_num
    new_tcp_hdr->ack_num   = htonl(con->ack_num); //stays the same

    
    new_tcp_hdr->rsvd       = htons(0);
    new_tcp_hdr->recv_win   = htons(1024);
    new_tcp_hdr->header_len = (sizeof(struct tcp_raw_hdr)) / 4;

    new_pkt->payload_len = capacity;
    new_pkt->payload     = pet_malloc(capacity);

    memcpy(new_pkt->payload, buf, new_pkt->payload_len);

    new_tcp_hdr->checksum  = 0;
    new_tcp_hdr->checksum = __calculate_chksum(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip, new_pkt);

    pet_printf("Outgoing DATA packet:\n");
    print_tcp_header(new_tcp_hdr);

    /* sends the packet */
    ipv4_pkt_tx(new_pkt, con->ipv4_tuple.remote_ip);
    con->seq_num = con->seq_num + capacity;

    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


int tcp_send(struct socket * sock)
{
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    struct tcp_connection * con       = get_and_lock_tcp_con_from_sock(tcp_state->con_map, sock);

    if (con->con_state != ESTABLISHED) {
        log_error("TCP connection is not established\n");
        goto err;
    }

    __send_data_pkt(con);
    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


int __tcp_send_fin(struct tcp_connection *con)
{
    pet_printf("Creating a FIN packet\n");
    struct packet       * new_pkt       = NULL;
    struct tcp_raw_hdr  * new_tcp_hdr   = NULL;
    void                * buf           = NULL;

    new_pkt     = create_empty_packet();
    new_tcp_hdr = __make_tcp_hdr(new_pkt, 0);

    new_tcp_hdr->src_port  = htons(con->ipv4_tuple.local_port);
    new_tcp_hdr->dst_port  = htons(con->ipv4_tuple.remote_port);

    new_tcp_hdr->flags.ACK   = 1;
    new_tcp_hdr->flags.FIN   = 1;
    new_tcp_hdr->seq_num   = htonl(con->seq_num); //prev seq_num
    new_tcp_hdr->ack_num   = htonl(con->ack_num); //stays the same

    
    new_tcp_hdr->rsvd       = htons(0);
    new_tcp_hdr->recv_win   = htons(1024);
    new_tcp_hdr->header_len = (sizeof(struct tcp_raw_hdr)) / 4;

    new_pkt->payload_len = 0;
    new_pkt->payload     = pet_malloc(0);

    memcpy(new_pkt->payload, buf, new_pkt->payload_len);

    new_tcp_hdr->checksum  = 0;
    new_tcp_hdr->checksum = __calculate_chksum(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip, new_pkt);

    pet_printf("Outgoing FIN packet:\n");
    print_tcp_header(new_tcp_hdr);

    /* sends the packet */
    ipv4_pkt_tx(new_pkt, con->ipv4_tuple.remote_ip);

    return 0;
}


/* Petnet assumes SO_LINGER semantics, so if we'ere here there is no pending write data */
int tcp_close(struct socket * sock)
{
    pet_printf("The application layer just asked us to close a connection\n");

    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    struct tcp_connection * con       = get_and_lock_tcp_con_from_sock(tcp_state->con_map, sock);

    switch (con->con_state) {
        case ESTABLISHED:
        case SYN_RCVD:
            pet_printf("App asked to close an established or syn_rcvd con\n");
            /* send fin, transition to FIN_WAIT1 */
            con->con_state = FIN_WAIT1;
            __tcp_send_fin(con);
            break;
        case CLOSE_WAIT:
            pet_printf("App asked to close a close_wait con\n");
            /* send fin, transition to last ack */
            con->con_state = LAST_ACK;
            __tcp_send_fin(con);


            put_and_unlock_tcp_con(con);

            /* wait for the last ack to arrive then remove the tcp_con */
            while(1){
                con = get_and_lock_tcp_con_from_sock(tcp_state->con_map, sock);
                if (con->con_state == CLOSED){
                    break;
                }
                put_and_unlock_tcp_con(con);
            }

            /* con state is closed now, remove it */
            pet_printf("Removing con from con map\n");
            remove_tcp_con(tcp_state->con_map, con);

            return 0;
        case SYN_SENT:
            pet_printf("App asked to close a syn_sent con\n");
            break;
        default:
            goto err;
    }

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;

	return 0;
}

int __tcp_send_ack(struct ipv4_addr* src_ip, struct ipv4_addr* dst_ip,
                   uint16_t src_port, uint16_t dst_port, 
                   uint32_t seq_num, uint32_t ack_num)
{
    pet_printf("Creating an ACK packet\n");
    struct packet       * new_pkt       = NULL;
    struct tcp_raw_hdr  * new_tcp_hdr   = NULL;
    void                * buf           = NULL;
    size_t              len             = 0;

    new_pkt     = create_empty_packet();
    new_tcp_hdr = __make_tcp_hdr(new_pkt, 0);

    new_tcp_hdr->src_port  = src_port;
    new_tcp_hdr->dst_port  = dst_port;

    /* TODO: Make the seq num random */
    new_tcp_hdr->seq_num   = seq_num;
    new_tcp_hdr->ack_num   = ack_num; 

    
    new_tcp_hdr->flags.ACK = 1;
    new_tcp_hdr->rsvd       = htons(0);
    new_tcp_hdr->recv_win  = htons(1024);
    new_tcp_hdr->header_len = (sizeof(struct tcp_raw_hdr) + len) / 4;

    new_pkt->payload_len = len;
    new_pkt->payload     = pet_malloc(len);

    memcpy(new_pkt->payload, buf, new_pkt->payload_len);

    new_tcp_hdr->checksum  = 0;
    new_tcp_hdr->checksum = __calculate_chksum(src_ip, dst_ip, new_pkt);

    pet_printf("Outgoing ACK packet:\n");
    print_tcp_header(new_tcp_hdr);

    /* sends the packet */
    ipv4_pkt_tx(new_pkt, dst_ip);

    return 1;
}


int __handle_incoming_synack(struct tcp_connection * con)
{
    if (con->con_state != SYN_SENT) {
        log_error("TCP connection state not SYN_SENT\n");
        goto err;
    }

    /* recieve the synack packet and send an ack */

    /* fields reversed since we are using data from the incoming packet */
    __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                   htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                   htonl(con->seq_num), htonl(con->ack_num));

    /* mark the tcp connection as established */
    con->con_state = ESTABLISHED;

    /* mark the socket for the tcp connection as connected */
    pet_socket_connected(con->sock);

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


/* create a synack packet and send it */
int __tcp_send_synack(struct tcp_connection *con)
{
    pet_printf("Creating a SYNACK packet\n");
    struct packet       * new_pkt       = NULL;
    struct tcp_raw_hdr  * new_tcp_hdr   = NULL;
    void                * buf           = NULL;
    size_t              len             = 0;

    new_pkt     = create_empty_packet();
    new_tcp_hdr = __make_tcp_hdr(new_pkt, 0);

    new_tcp_hdr->src_port  = htons(con->ipv4_tuple.local_port);
    new_tcp_hdr->dst_port  = htons(con->ipv4_tuple.remote_port);

    /* TODO: Make the seq num random */
    new_tcp_hdr->seq_num   = htons(1000); 
    new_tcp_hdr->ack_num   = htonl(con->ack_num);

    new_tcp_hdr->flags.SYN = 1;
    new_tcp_hdr->flags.ACK = 1;
    new_tcp_hdr->rsvd       = htons(0);
    new_tcp_hdr->recv_win  = htons(1024);
    new_tcp_hdr->header_len = (sizeof(struct tcp_raw_hdr) + len) / 4;

    new_pkt->payload_len = len;
    new_pkt->payload     = pet_malloc(len);

    memcpy(new_pkt->payload, buf, new_pkt->payload_len);

    new_tcp_hdr->checksum  = 0;
    new_tcp_hdr->checksum = __calculate_chksum(con->ipv4_tuple.local_ip,
                                               con->ipv4_tuple.remote_ip,
                                               new_pkt);

    print_tcp_header(new_tcp_hdr);

    /* sends the packet */
    ipv4_pkt_tx(new_pkt, con->ipv4_tuple.remote_ip);

    return 0;
}


static int
__handle_incoming_syn(struct packet * pkt)
{
    struct ipv4_raw_hdr   * ipv4_hdr   = (struct ipv4_raw_hdr *)pkt->layer_3_hdr;
    struct tcp_raw_hdr    * tcp_hdr    = NULL;
    struct ipv4_addr * src_ip = NULL;
    struct ipv4_addr * dst_ip = NULL;

    tcp_hdr  = __get_tcp_hdr(pkt);

    src_ip   = ipv4_addr_from_octets(ipv4_hdr->src_ip);
    dst_ip   = ipv4_addr_from_octets(ipv4_hdr->dst_ip);

    /* Get the connection and make sure it has been established pls */
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    struct tcp_connection * con       = get_and_lock_tcp_con_from_ipv4(tcp_state->con_map,
                                                                       dst_ip, dst_ip,
                                                                       ntohs(tcp_hdr->dst_port),
                                                                       ntohs(tcp_hdr->dst_port));

    if (!con) {
        log_error("Failed to get the TCP connection for the incoming packet.\n");
        return -1;
    }

    switch(con->con_state) {
        case LISTEN:
            pet_printf("Recieved a SYN packet on a listening socket.\n");
            /* Replace the tcp con in the con map with one that has the correct src and dst info */
            struct socket* sock = con->sock;
            put_and_unlock_tcp_con(con);
            con = create_ipv4_tcp_con(tcp_state->con_map, dst_ip, src_ip, 
                                      ntohs(tcp_hdr->dst_port), ntohs(tcp_hdr->src_port));

            if (con == NULL) {
                log_error("Failed to create an ipv4 tcp con\n");
                goto err;
            }

            int ret;
            ret = add_sock_to_tcp_con(tcp_state->con_map, con, sock);
            
            if (ret == -1) {
                log_error("Failed to add the new socket to the new tcp con\n");
                goto err;
            }

            con->con_state = SYN_RCVD;
            con->seq_num = 1024;
            con->ack_num = ntohl(tcp_hdr->seq_num) + 1;
            __tcp_send_synack(con);
            break;
        default:
            log_error("Recieved a SYN packet on an unimplemented state.\n");
            return -1;
    }

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


static int
__handle_incoming_ack(struct tcp_connection * con)
{
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    switch(con->con_state) {
        case LAST_ACK:
            pet_printf("Got an ACK in a last ack connection\n");
            /* in CLOSE_WAIT state we are waiting for the application to close us */
            con->con_state = CLOSED;
            break;
        case ESTABLISHED:
            pet_printf("Got an ACK in an established state\n");
            break;
        case SYN_RCVD:
            pet_printf("Recieved an ack from the syn_rcvd state (after sending synack)\n");
            con->con_state = ESTABLISHED;

            /* accept the connection and save the socket into a new tcp connection (?)*/
            struct socket* sock = pet_socket_accepted(con->sock,
                                                      con->ipv4_tuple.remote_ip,
                                                      con->ipv4_tuple.remote_port);

            int ret;
            ret = add_sock_to_tcp_con(tcp_state->con_map, con, sock);
            
            if (ret == -1) {
                log_error("Failed to add the new socket to the new tcp con\n");
                goto err;
            }

            break;
        case FIN_WAIT1:
        case FIN_WAIT2:
            /* recv ack, transition to finwait2, now waiting for a FIN */
            con->con_state = FIN_WAIT2;
            pet_socket_closed(con->sock);
            break;
        case CLOSING:
            con->con_state = TIME_WAIT;

            /* TODO: Wait 2 MS */

            pet_socket_closed(con->sock);

            /* con state is closed now, remove it */
            pet_printf("Removing con from con map\n");
            remove_tcp_con(tcp_state->con_map, con);
            break;
        default:
            log_error("Recieved a ACK in an non-implemented state.\n");
            log_error("STATE: %d\n", con->con_state);
            goto err;
    }

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


static int
__handle_incoming_finack(struct tcp_connection * con)
{
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    switch(con->con_state) {
        case FIN_WAIT1:
        case FIN_WAIT2:
            /* send ack, transition to CLOSING, wait 2MS then close */
            __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                           htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                           htonl(con->seq_num), htonl(con->ack_num));

            con->con_state = TIME_WAIT;

            /* TODO: Wait 2 MS */

            pet_socket_closed(con->sock);
            /* con state is closed now, remove it */
            pet_printf("Removing con from con map\n");
            remove_tcp_con(tcp_state->con_map, con);
            break;
        default:
            log_error("Recieved a FINACK in an unimplemented state.\n");
            goto err;
    }

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}

/* we want to send an ack and update the connection's state*/
static int
__handle_incoming_fin(struct tcp_connection * con)
{
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    switch(con->con_state) {
        case ESTABLISHED:
            pet_printf("Got a FIN in an established connection\n");
            /* recv fin, send ack, transition to CLOSE_WAIT */
            __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                           htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                           htonl(con->seq_num), htonl(con->ack_num));

            /* in CLOSE_WAIT state we are waiting for the application to close us */
            con->con_state = CLOSE_WAIT;

            /* potentially, we should update the socket state to closed, so that the recv function 
             * returns a 0, and we break out of the loop inside simple_tcp_client.c */
            pet_socket_closed(con->sock);
            break;
        case FIN_WAIT1:
            /* send ack, transition to CLOSING, wait 2MS then close */
            __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                           htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                           htonl(con->seq_num), htonl(con->ack_num));

            con->con_state = CLOSING;
            break;
        case FIN_WAIT2:
            /* send ack, transition to Time_wait, wait 2MS then close */
            __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                           htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                           htonl(con->seq_num), htonl(con->ack_num));

            con->con_state = TIME_WAIT;

            /* TODO: wait 2ms */

            pet_socket_closed(con->sock);
            /* con state is closed now, remove it */
            pet_printf("Removing con from con map\n");
            remove_tcp_con(tcp_state->con_map, con);
            break;
        default:
            log_error("Recieved a FIN in an undefined state.\n");
            goto err;
    }

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}

/* pass data to socket, send an ack */
static int
__handle_incoming_psh(struct tcp_connection * con, struct packet * pkt)
{
    if (!con || con->con_state != ESTABLISHED) {
        log_error("TCP connection is not established\n");
        goto err;
    }

    void * payload   = NULL;
    payload  = __get_payload(pkt);
    uint32_t payload_len = pkt->payload_len;

    pet_printf("Payload Len: %d\n", payload_len);
    pet_printf("Payload: %s\n", payload);

    uint32_t  recv_capacity = pet_socket_recv_capacity(con->sock);

    if (recv_capacity < payload_len) {
        log_error("Not enough space on the socket to write the payload\n");
        goto err;
    }

    int ret;
    ret = pet_socket_received_data(con->sock, payload, (size_t)payload_len);

    if (ret != 0){
        pet_printf("Failed to pass the data from a PSH packet to the socket layer\n");
    }

    __tcp_send_ack(con->ipv4_tuple.local_ip, con->ipv4_tuple.remote_ip,
                   htons(con->ipv4_tuple.local_port), htons(con->ipv4_tuple.remote_port),
                   htonl(con->seq_num), htonl(con->ack_num));
    pet_printf("After the ack before returning from the psh\n");

    put_and_unlock_tcp_con(con);
    return 0;

    err:
        if (con) put_and_unlock_tcp_con(con);
        return -1;
}


struct tcp_connection *
__get_tcp_con_from_ipv4(struct packet * pkt){
    struct ipv4_raw_hdr   * ipv4_hdr   = (struct ipv4_raw_hdr *)pkt->layer_3_hdr;
    struct tcp_raw_hdr    * tcp_hdr    = NULL;
    struct ipv4_addr      * src_ip     = NULL;
    struct ipv4_addr      * dst_ip     = NULL;

    tcp_hdr  = __get_tcp_hdr(pkt);

    src_ip   = ipv4_addr_from_octets(ipv4_hdr->src_ip);
    dst_ip   = ipv4_addr_from_octets(ipv4_hdr->dst_ip);

    /* Get the connection and make sure it has been established pls */
    struct tcp_state      * tcp_state = petnet_state->tcp_state;
    struct tcp_connection * con       = get_and_lock_tcp_con_from_ipv4(tcp_state->con_map,
                                                                       dst_ip, src_ip,
                                                                       ntohs(tcp_hdr->dst_port),
                                                                       ntohs(tcp_hdr->src_port));

    return con;
}

static int
__tcp_pkt_rx_ipv4(struct packet * pkt)
{
    struct tcp_raw_hdr    * tcp_hdr    = NULL;
    tcp_hdr                     = __get_tcp_hdr(pkt);
    
    /* there isn't a tcp connection yet for incoming syn packets*/
    if (tcp_hdr->flags.SYN && !tcp_hdr->flags.ACK) {
        pet_printf("SYN Packet from Client:\n");
        print_tcp_header(tcp_hdr);

        __handle_incoming_syn(pkt);
        return 0;
    }

    struct tcp_connection * con = __get_tcp_con_from_ipv4(pkt);

    if (!con) {
        log_error("Failed to get the TCP connection for the incoming packet.\n");
        return -1;
    }

    /* update the connection's state nums based on the latest incoming packet */
    __get_payload(pkt);
    /* update the seq and ack numbers on the tcp con */
    con->seq_num = ntohl(tcp_hdr->ack_num);
    con->ack_num = ntohl(tcp_hdr->seq_num) + pkt->payload_len;
    if ((tcp_hdr->flags.SYN && tcp_hdr->flags.ACK) || tcp_hdr->flags.FIN){
        con->ack_num = ntohl(tcp_hdr->seq_num) + 1;
    }

    /* types of packets based on flags that should have tcp connections */
    if (tcp_hdr->flags.SYN && tcp_hdr->flags.ACK){
        pet_printf("Incoming SYNACK Packet:\n");
        print_tcp_header(tcp_hdr);

        __handle_incoming_synack(con);
    }
    else if (tcp_hdr->flags.PSH) {
        pet_printf("Incoming PSH Packet:\n");
        print_tcp_header(tcp_hdr);

        __handle_incoming_psh(con, pkt);
        pet_printf("After the psh\n");
    }
    else if (tcp_hdr->flags.FIN && tcp_hdr->flags.ACK) {
        pet_printf("Incoming FINACK packet:\n");
        print_tcp_header(tcp_hdr);
    
        __handle_incoming_finack(con);
    }
    else if (tcp_hdr->flags.FIN) {
        pet_printf("Incoming FIN packet:\n");
        print_tcp_header(tcp_hdr);
    
        __handle_incoming_fin(con);
    }
    else if (tcp_hdr->flags.ACK) {
        pet_printf("Incoming ACK packet:\n");
        print_tcp_header(tcp_hdr);
    
        __handle_incoming_ack(con);
    }

    return 0;
}


int tcp_pkt_rx(struct packet * pkt)
{
	if (pkt->layer_3_type == IPV4_PKT) {
        __tcp_pkt_rx_ipv4(pkt);
	}

	return -1;
}

int tcp_init(struct petnet * petnet_state)
{
	struct tcp_state * state = pet_malloc(sizeof(struct tcp_state));

	state->con_map = create_tcp_con_map();

	petnet_state->tcp_state = state;

	return 0;
}
