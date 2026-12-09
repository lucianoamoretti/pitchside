# Pitchside API

Servidor de contas do Pitchside (Cloudflare Worker + Workers KV).

- `POST /signup` e `POST /login` com `{ email, password }` devolvem `{ token }`.
- Com `Authorization: Bearer <token>`: `GET /me`, `POST /logout`, `POST /password`,
  `GET|PUT /state` (escalação, nomes, cores, táticas) e `GET /plays`, `PUT|DELETE /plays/:id`.

Publicar: `npx wrangler deploy` (precisa de `CLOUDFLARE_API_TOKEN` com Workers e KV).
