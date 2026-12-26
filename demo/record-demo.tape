# Records demo/demo.gif with VHS (https://github.com/charmbracelet/vhs), in about 15 seconds.
#
#   npm ci && npm run build && vhs demo/record-demo.tape
#
# Everything on screen is real output. tests/integration/demo.test.ts runs the same commands.
Output demo/demo.gif

Require node
Set Shell bash
Set FontSize 24
Set Width 1200
Set Height 480
Set Padding 24
Set TypingSpeed 25ms
Set Theme "Catppuccin Mocha"

Hide
Type "source demo/prepare.sh"
Enter
Sleep 1s
Wait@60s
Show

# 1. Personal data and keys are masked on their way to the agent.
Type `agent "SELECT name, email, ssn, stripe_key FROM customers LIMIT 3"`
Enter
Wait
Sleep 3s

# 2. SQL that writes is blocked.
Type `agent "DELETE FROM customers WHERE id = 2"`
Enter
Wait
Sleep 3s

# 3. The log has both calls, and none of the data.
Type `mcp-breakwater audit --policy policy.yaml --tail 2`
Enter
Wait
Sleep 3s
