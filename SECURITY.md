# Security

Touchstone runs other people's tools, so the main thing it promises is
that a run stays inside its own Docker network. If you find a way for a
tool under test to reach the internet, the host, or another run's network,
please report it privately through GitHub's "Report a vulnerability"
button on this repository rather than in a public issue.

Local mode (`-local`) is not sealed and doesn't claim to be.
