# wp81ssh

A minimal SSH-2 client for **Windows Phone 8.1**.

![Example](Capture001.PNG)

---

### Supported Algorithms

| Layer | Algorithm |
|---|---|
| Key Exchange | `curve25519-sha256` |
| Host Key | `ssh-ed25519` |
| Cipher | `aes256-ctr` |
| MAC | `hmac-sha2-256` |

Tested with the following SSH servers:  
- SSH-2.0-OpenSSH_for_Windows_9.5
- OpenSSH_9.6p1 Ubuntu-3ubuntu13.16

---

## Usage

```
wp81ssh.exe [-p port] [user@]host
wp81ssh.exe [-p port] -u user host
```


### Examples

```
wp81ssh.exe user@192.168.1.17
wp81ssh.exe -p 2222 user@192.168.1.17
wp81ssh.exe -p 2222 -u user 192.168.1.17
```

The client will prompt for a password on stderr with echo disabled.

---

## Deployment

- [Install a telnet server on the phone](https://github.com/fredericGette/wp81documentation/tree/main/telnetOverUsb#readme), in order to run the application.  
- Manually copy the executable from the root of this GitHub repository to the shared folder of the phone.
> [!NOTE]
> When you connect your phone with a USB cable, this folder is visible in the Explorer of your computer. And in the phone, this folder is mounted in `C:\Data\USERS\Public\Documents`

