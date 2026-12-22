#ifndef VAULT_SSH_H
#define VAULT_SSH_H
#include <stdint.h>
#include <stddef.h>
void *vault_ssh_start(const char *path);
void vault_ssh_stop(void *handle);
int32_t vault_ssh_replace(void *handle, const uint8_t *json, size_t length);
void vault_ssh_lock(void *handle);
char *vault_ssh_poll(void *handle);
void vault_ssh_free_string(char *value);
int32_t vault_ssh_respond(void *handle, uint64_t request_id, int32_t allow);
int32_t vault_ssh_pending(void *handle, uint64_t request_id);
#endif
