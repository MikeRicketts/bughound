"""The web addresses of Node apps. Every app here is made up."""
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hunter")]
import routes
import snapshot
from tools import FileTools


def listed(files, packages=None):
    return {f"{one['method']} {one['path']}": one for one in routes.Routes(files, packages).addresses()}


class RoutesTests(unittest.TestCase):
    def check(self, files, *expected, packages=None):
        found = listed(files, packages)
        self.assertEqual(sorted(found), sorted(expected))
        return found

    def test_express_routers_in_several_files(self):
        found = self.check({
            "src/app.ts": 'import express from "express";\nimport api from "./api";\nimport { users as people } from "./users.js";\nconst BASE = "/v1";\nconst app = express();\napp.use(cors());\n'
                          'app.use(`${BASE}/api`, limit, api);\napp.use("/people", people);\napp.get("/health", (req, res) => res.send("ok"));\napp.get("env");\n',
            "src/api/index.ts": 'import { Router } from "express";\nconst api: Router = Router();\napi.use("/notes", require("./notes"));\nexport default api;\n',
            "src/api/notes.js": 'const router = require("express").Router({ mergeParams: true });\nrouter.route("/:id").get(show).put(change).delete(remove);\n// router.get("/old", gone);\n'
                                'router.post("/", wrap(async (req, res) => {}));\nmodule.exports = router;\n',
            "src/users.ts": 'import * as express from "express";\nimport { me } from "./controller";\nexport const users = express.Router();\nusers.all(["/me", "/self"], requireAuth, me);\n',
            "src/controller.ts": "export const me = (req, res) => {};\n",
        }, "GET /v1/api/notes/:id", "PUT /v1/api/notes/:id", "DELETE /v1/api/notes/:id", "POST /v1/api/notes", "GET /health", "ANY /people/me", "ANY /people/self")
        self.assertEqual((found["GET /health"]["file"], found["GET /health"]["line"], found["ANY /people/me"]["leads"]), ("src/app.ts", 9, " -> src/controller.ts:me"))

    def test_a_function_that_gets_the_app_or_makes_a_router(self):
        self.check({
            "index.js": 'const app = require("express")();\nrequire("./admin")(app, options);\nconst make = require("./things");\napp.use("/things", make({ big: true }));\n',
            "admin.js": 'module.exports = function (app, options) {\n  app.get("/admin/users", (req, res) => {});\n};\n',
            "things.js": 'const express = require("express");\nmodule.exports = (options) => {\n  const router = express.Router();\n  router.get("/:id", (req, res) => {});\n  return router;\n};\n',
        }, "GET /admin/users", "GET /things/:id")

    def test_a_router_in_two_places_and_one_in_none(self):
        found = self.check({
            "app.js": 'import express from "express";\nimport one from "./one.js";\nimport two from "./two.js";\nconst app = express();\napp.use("/a", one);\napp.use("/b", one);\nfor (const at of places) add(at, two);\n',
            "one.js": 'import { Router } from "express";\nconst router = Router();\nrouter.get("/x", show);\nexport default router;\n',
            "two.js": 'import { Router } from "express";\nconst router = Router();\nrouter.get("/y", show);\nexport default router;\n',
        }, "GET /a/x", "GET /b/x", "GET /y")
        self.assertEqual((found["GET /a/x"]["leads"], found["GET /y"]["leads"]), ("", routes.UNKNOWN))

    def test_koa_fastify_and_hono(self):
        self.check({"koa.js": 'const Router = require("@koa/router");\nconst router = new Router({ prefix: "/koa" });\nrouter.get("/a", list).post("/a", add);\napp.use(router.routes());\n'}, "GET /koa/a", "POST /koa/a")
        self.check({
            "main.ts": 'import Fastify from "fastify";\nimport notes from "./notes";\nconst fastify = Fastify({ logger: true });\nfastify.register(notes, { prefix: "/notes" });\n',
            "notes.ts": 'export default async function (fastify: FastifyInstance, options: object) {\n  fastify.get<{ Params: { id: string } }>("/:id", async (request) => load(request));\n'
                        '  fastify.route({ method: ["PUT", "PATCH"], url: "/:id", handler: save });\n}\n',
        }, "GET /notes/:id", "PUT /notes/:id", "PATCH /notes/:id")
        self.check({
            "index.ts": 'import { Hono } from "hono";\nimport { notes } from "./notes";\nconst app = new Hono().basePath("/api");\napp.route("/notes", notes);\nexport default app;\n',
            "notes.ts": 'import { Hono } from "hono";\nexport const notes = new Hono()\n  .get("/", (c) => c.json(all()))\n  .delete("/:id", guard, (c) => c.json(gone()));\n',
        }, "GET /api/notes", "DELETE /api/notes/:id")

    def test_nest(self):
        found = self.check({
            "src/main.ts": 'const app = await NestFactory.create(AppModule);\napp.setGlobalPrefix("api", { exclude: ["health", "share/:key"] });\napp.enableVersioning({ type: VersioningType.URI, defaultVersion: "1" });\n',
            "src/notes.controller.ts": 'import { Controller, Get, Post } from "@nestjs/common";\n@UseGuards(JwtGuard)\n@Controller("notes")\nexport class NotesController {\n  @Get()\n  list() {}\n\n  @Get(":id")\n  one(@Param("id") id: string) {}\n\n'
                                       '  @HttpCode(200)\n  @Post("search")\n  search(@Body() dto: SearchDto) {}\n}\n',
            "src/health.controller.ts": '@Controller()\nexport class HealthController {\n  @Get("health")\n  check() {}\n\n  @Get("share/:id")\n  share() {}\n}\n',
            "src/notes.controller.spec.ts": '@Controller("fake")\nclass Fake {\n  @Get("x")\n  x() {}\n}\n',
        }, "GET /api/v1/notes", "GET /api/v1/notes/:id", "POST /api/v1/notes/search", "GET /health", "GET /share/:id")
        self.assertEqual(found["POST /api/v1/notes/search"]["line"], 12)

    def test_the_place_of_the_file_is_the_address(self):
        self.check({
            "apps/web/pages/api/v1/links/[id]/index.ts": 'export default async function links(req, res) {\n  if (req.method === "GET") return one();\n  else if (req.method === "DELETE") return gone();\n}\n',
            "apps/web/pages/api/hello.ts": "export default (req, res) => res.json(1);\n",
            "apps/web/pages/api/helper.ts": "export const helper = 1;\n",
            "src/app/(dashboard)/api/notes/[id]/route.ts": "export async function GET() {}\nexport const PATCH = guard(async () => {});\nexport const dynamic = 'force-dynamic';\n",
            "src/app/api/auth/[...all]/route.ts": "export const { GET, POST } = handlers;\n",
        }, "GET /api/v1/links/[id]", "DELETE /api/v1/links/[id]", "ANY /api/hello", "GET /api/notes/[id]", "PATCH /api/notes/[id]", "GET /api/auth/[...all]", "POST /api/auth/[...all]")
        found = self.check({
            "src/routes/api/items/[id]/+server.ts": "export const GET: RequestHandler = async () => {};\nexport async function DELETE() {}\n",
            "src/routes/(app)/login/+page.server.ts": "export const load = async () => {};\nexport const actions: Actions = {\n  default: async ({ request }) => {},\n  reset: async () => { return { a: 1 }; },\n};\n",
            "src/routes/(app)/login/+page.svelte": "<form method=post>",
        }, "GET /api/items/[id]", "DELETE /api/items/[id]", "GET /login", "POST /login", "POST /login?/reset")
        self.assertEqual(found["POST /login?/reset"]["line"], 4)
        self.check({"server/api/notes/[id].delete.ts": "export default defineEventHandler(async (event) => {});\n", "server/api/notes/index.ts": "export default defineEventHandler(() => []);\n",
                    "server/api/plain.ts": "export const other = 1;\n"}, "DELETE /api/notes/[id]", "ANY /api/notes")

    def test_what_is_not_an_address(self):
        self.check({
            "client/src/api.ts": 'import axios from "axios";\nconst api = axios.create();\napi.get("/notes").then((r) => r.data);\n',
            "web/page.ts": 'import api from "./api";\napi.post("/notes", { a: 1 }, () => {});\naxios.get("/x");\nrouter.push("/y");\nbyRouter.get("/z");\n',
            "src/cache.ts": 'const cache = new Map();\ncache.get("/a", () => 1);\napp.get(DatabaseService).open();\n',
            "test/app.js": 'const app = require("express")();\napp.get("/in-a-test", (req, res) => {});\n',
            "src/app.test.js": 'const app = require("express")();\napp.get("/in-a-test", (req, res) => {});\n',
            "vendor.js": 'const app=express();app.get("/minified",(a,b)=>{});' + "x;" * 2000,
            "src/text.js": 'const help = `app.get("/in-a-text", (req, res) => {})`;\n// app.get("/in-a-note", (req, res) => {});\n',
        })

    def test_what_is_put_together_while_the_app_runs_is_marked(self):
        self.check({"app.js": 'const app = express();\nconst PATHS = ["/one", "/two"];\napp.get(PATHS, (req, res) => {});\napp.get(where, (req, res) => {});\napp.get(`/${kind}/list`, (req, res) => {});\napp.get("/p" + rest, (req, res) => {});\n'},
                   "GET /one", "GET /two", "GET /${where}", "GET /${kind}/list", "GET /p${...}")

    def test_packages_of_the_same_repository(self):
        files = {"apps/api/src/index.ts": 'import express from "express";\nimport { notes } from "@acme/notes";\nimport { log } from "@/log";\nconst app = express();\napp.use("/notes", notes);\n', "apps/api/src/log.ts": "export const log = 1;\n",
                 "packages/notes/src/index.ts": 'export * from "./router";\n', "packages/notes/src/router.ts": 'import { Router } from "express";\nimport type { Big } from "./types";\nexport const notes = Router();\nnotes.get("/all", list);\n', "packages/notes/src/types.ts": "export type Big = 1;\n"}
        node = routes.Routes(files, {"packages/notes": "@acme/notes", "apps/api": "api"})
        self.assertEqual([one["path"] for one in node.addresses()], ["/notes/all"])
        near = node.near(["packages/notes/src/router.ts"])
        self.assertEqual(near[:2], ["packages/notes/src/router.ts", "apps/api/src/index.ts"])
        self.assertIn("apps/api/src/log.ts", near)
        self.assertNotIn("packages/notes/src/types.ts", near)

    def test_the_file_that_uses_a_router_is_shown_when_its_place_was_not_found(self):
        node = routes.Routes({"lib/start.js": 'const app = require("express")();\nconst share = require("./share");\nfunction at(path, router) { app.use(path, router); }\nat("/share", share({}));\n',
                              "lib/share.js": 'module.exports = (options) => {\n  const router = require("express").Router();\n  router.get("/:id", (req, res) => {});\n  return router;\n};\n', "lib/other.js": 'const name = "share";\n'})
        self.assertEqual([one["path"] + one["leads"] for one in node.addresses()], ["/:id" + routes.UNKNOWN])
        self.assertEqual(node.near(["lib/share.js"]), ["lib/share.js", "lib/start.js"])

    def test_odd_code_does_not_stop_it(self):
        for text in ("", "app.get(", 'const app = express();\napp.get("/a", (req', "}}}))) app.use('/x', )", "import a from './a';\nexport default a;\napp.use('/a', a);", "const router = Router();\nrouter.use('/again', router);\nrouter.get('/x', f);",
                     "@Controller(\nclass", "export const actions = ", "const a = b;\nconst b = a;\napp.use('/b', b);", "\u2028app.get('/\ud83d\ude00', (r) => 1)"):
            for name in ("a.js", "src/routes/+page.server.ts", "pages/api/a.ts"):
                routes.Routes({name: text}).addresses()

    def test_a_snapshot(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, text in {"package.json": "[", "packages/a/package.json": '{"name": "@acme/a"}', "server.js": 'const app = require("express")();\napp.use("/a", require("@acme/a"));\n',
                               "packages/a/index.js": 'const router = require("express").Router();\nrouter.get("/b", (req, res) => {});\nmodule.exports = router;\n', "node_modules/x/index.js": 'app.get("/x", (req, res) => {});\n'}.items():
                (root / "repo" / name).parent.mkdir(parents=True, exist_ok=True)
                (root / "repo" / name).write_text(text)
            snapshot.create(root / "repo", root / "snap")
            self.assertEqual([one["path"] for one in routes.of(FileTools(root / "snap")).addresses()], ["/a/b"])


if __name__ == "__main__":
    unittest.main()
