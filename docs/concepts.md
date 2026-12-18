# Concepts in plain words

The cast:

| Name                                      | Who it is                                                        | In this kit                               |
| ----------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------- |
| **MCP client**                            | The app that wants access: ChatGPT, Claude, Claude Code, VS Code | identified by its **client id**           |
| **MCP server** (resource)                 | Your server that answers tool calls                              | checks tokens with `createResourceServer` |
| **Sign-in server** (authorization server) | Issues tokens after the user agrees                              | `createAuthServer`                        |
| **Your app**                              | Has users, a login and a consent page                            | you call `interactions.approve()`         |

**Client id as a URL (CIMD).** Instead of registering with you first, ChatGPT and Claude use a URL as their client id. The URL serves a small JSON document with their name and return addresses. The kit downloads it, checks it, and caches it.

**PKCE.** The client makes a secret (the "verifier") and sends only its hash at the start. To get tokens it must show the secret, so a stolen code is useless.

**Resource / audience.** Each token names the one MCP server it is for. Your MCP server refuses tokens meant for any other.

**Refresh tokens.** Each use gives a new one and retires the old one. If a retired one turns up again, someone copied it, so the whole chain is cancelled. A retry within 10 seconds of a lost answer is the one exception.

**Grant.** "User X allowed app Y to use server Z with scopes S." It's what a "Connected apps" page lists and what **Disconnect** ends.

**Interaction.** The few minutes between "ChatGPT asked" and "the user pressed Allow". The kit gives your page a one-time id for it.
