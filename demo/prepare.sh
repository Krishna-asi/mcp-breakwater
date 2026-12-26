# Prepares the shell for record-demo.tape, before the recording starts. Run "npm run build" first.
repo=$PWD
temp=$(mktemp -d)
# Keeps the recording out of your own ~/.mcp-breakwater.
export HOME=$temp USERPROFILE=$temp
node examples/demo-sandbox/setup.mjs "$temp/shop" > /dev/null
cd "$temp/shop"
agent() { node "$repo/demo/agent.mjs" "$@"; }
mcp-breakwater() { node "$repo/dist/cli.js" "$@"; }
clear
