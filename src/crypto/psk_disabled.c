/* librist built with psk_encryption=false: the PSK entry points without any cipher.
 *
 * Peer creation refuses a secret or key size, so every key stays at key_size 0: gre.c never
 * encrypts and the receive path drops encrypted packets before decrypting. The encrypt and
 * decrypt entry points are therefore unreachable; they zero the output instead of passing
 * the input through, so a regression can never put cleartext where ciphertext was expected.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "config.h"
#include "psk.h"
#include <string.h>

#if HAVE_PSK_ENCRYPTION
#error "psk_disabled.c is only built with psk_encryption=false"
#endif

int _librist_crypto_psk_rist_key_init(struct rist_key *key, uint32_t key_size, uint32_t rotation, const char *password, bool odd)
{
	(void)rotation;
	memset(key, 0, sizeof(*key));
	key->odd = odd;
	if (key_size || (password && password[0])) {
		return -1;
	}
	return 0;
}

int _librist_crypto_psk_rist_key_destroy(struct rist_key *key)
{
	(void)key;
	return 0;
}

int _librist_crypto_psk_rist_key_clone(struct rist_key *key_in, struct rist_key *key_out)
{
	memset(key_out, 0, sizeof(*key_out));
	key_out->odd = key_in->odd;
	return 0;
}

void _librist_crypto_psk_decrypt(struct rist_key *key, uint8_t nonce[4], uint32_t seq_nbe, uint8_t gre_version, const uint8_t inbuf[], uint8_t outbuf[], size_t payload_len)
{
	(void)nonce;
	(void)seq_nbe;
	(void)gre_version;
	(void)inbuf;
	memset(outbuf, 0, payload_len);
	key->bad_decryption = true;
}

void _librist_crypto_psk_encrypt(struct rist_key *key, uint32_t seq_nbe, uint8_t gre_version, const uint8_t inbuf[], uint8_t outbuf[], size_t payload_len)
{
	(void)key;
	(void)seq_nbe;
	(void)gre_version;
	(void)inbuf;
	memset(outbuf, 0, payload_len);
}

void _librist_crypto_psk_encrypt_continue(struct rist_key *key, const uint8_t inbuf[], uint8_t outbuf[], size_t payload_len)
{
	(void)key;
	(void)inbuf;
	memset(outbuf, 0, payload_len);
}

int _librist_crypto_psk_set_passphrase(struct rist_key *key, const uint8_t *passphrase, size_t passphrase_len)
{
	(void)key;
	(void)passphrase;
	(void)passphrase_len;
	return -1;
}

void _librist_crypto_psk_get_passphrase(struct rist_key *key, const uint8_t **passphrase, size_t *passphrase_len)
{
	(void)key;
	*passphrase = NULL;
	*passphrase_len = 0;
}

void _librist_crypto_psk_preannounce_nonce(struct rist_key *key, const uint8_t nonce[4], uint32_t key_size_bits)
{
	(void)key;
	(void)nonce;
	(void)key_size_bits;
}
