# Adapters and runtimes

`auth.handle(request, { ip })` takes a Web `Request` and returns a `Response`, or `null` when the path isn't the kit's.

| Framework                       | Use                                                                                                       |
| ------------------------------- | --------------------------------------------------------------------------------------------------------- |
| Express 4/5                     | `app.use(toExpress(auth.handle))`. Mount before body parsers; it still works after them.                  |
| Fastify 4/5                     | `await app.register(fastifyMcpSignin(auth))`. Its own scope reads bodies raw; your parsers are untouched. |
| Hono (Node, Bun, Deno, Workers) | `app.use("*", honoMcpSignin(auth.handle))`                                                                |
| node:http                       | `const h = toNodeHandler(auth.handle); if (await h(req, res)) return;`                                    |
| Anything with Web Requests      | `await auth.handle(request, { ip })`                                                                      |

**Other requests are left alone.** `auth.handle` and `rs.handleMetadata` carry a `paths` list. The Express and node:http adapters check it first and pass every other request through untouched, so your own routes still get their bodies and your own size limits. Pass the handlers as they are: `toExpress(auth.handle)`, `toExpress(rs.handleMetadata)`. Wrapping one in your own arrow function drops `paths`, and the adapter then reads the body of every POST it sees. To combine handlers, copy the list: `Object.assign((r) => …, { paths: [...auth.handle.paths, ...rs.handleMetadata.paths] })`.

**IP addresses:** adapters pass `req.ip` (Express, Fastify) or the socket address. Configure your framework's trusted-proxy setting so this is the real client IP. Rate limits depend on it.

**Workers:** Node's DNS isn't available, so pass `clients.cimd.fetcher: createFetchFetcher()` and turn on the `global_fetch_strictly_public` compatibility flag. The fetch-based downloader refuses private IP literals and local names, but can't pin DNS; the platform flag covers that.
