#ifndef NYX_EXEC_H
#define NYX_EXEC_H

/* Resolve libroblox.so base, prime the Luau scan. Returns 0 on success. */
int nyx_init(void);

/* Base address of libroblox.so inside this process, or 0 if not mapped yet. */
unsigned long nyx_libroblox_base(void);

/* Run `code` as Luau. Returns a malloc'd string the caller must free(). */
char *nyx_execute(const char *code);

/* Current place id parsed from our own cmdline ("" when in the menu). */
const char *nyx_place_id(void);

#endif
