# Playbook: SSH brute force

## Identification
An SSH brute force is identified when one source IP produces many failed password attempts in a short time window. Record the source IP, the targeted host, the number of failures, the usernames tried and the time range. Check whether any login from the same IP succeeded.

## Containment
Block the attacking source IP on the targeted host with a firewall rule (for example iptables DROP on INPUT). Never block the IP of the monitoring platform or a loopback address. The block must be approved by a human analyst before it is applied.

## Investigation after a successful login
If a login succeeded after the failures, consider the account compromised and raise the severity to critical. List the active sessions of the account, review the commands run during the session, and look for new SSH keys, new users or scheduled tasks created by the attacker.

## Eradication and recovery
Reset the password of the compromised account, remove unknown SSH keys, disable password authentication and keep only key-based authentication. Restore any modified files from a trusted backup.

## Lessons learned
Write an incident report with the timeline, the actions taken and their approval. Consider rate limiting SSH, forbidding direct root login and restricting SSH to an administration network.