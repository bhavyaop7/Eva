"""Gray-box: routes and risky files from a source folder (eva/source_review.py) and `--source` in the plan."""

import json
import os
import shutil
import tempfile
import unittest

import helpers  # noqa: F401
from eva import agentrun, source_review as SR
from test_phase11_agents import PROVIDERS, scope

FILES = {
    "server/app.js": "const express=require('express');\napp.get('/api/orders/:id', h);\n"
                     "router.post(\"/api/orders\", h);\nconst q = db.query(`SELECT * FROM o WHERE id=${req.params.id}`);\n"
                     "res.redirect(req.query.next);\n",
    "app/views.py": "@app.route('/admin/export', methods=['POST'])\ndef ex():\n    subprocess.run(cmd, shell=True)\n"
                    "    return render_template_string(request.args['t'])\n",
    "app/urls.py": "urlpatterns = [path('invoices/<int:pk>/', v), re_path(r'^health$', h)]\n",
    "config/routes.rb": "Rails.application.routes.draw do\n  resources :projects\n  get '/me', to: 'users#me'\nend\n",
    "src/main/java/Ctl.java": "@GetMapping(\"/api/v1/users/{userId}\")\npublic User u() { return repo.findById(id); }\n",
    "cmd/main.go": "http.HandleFunc(\"/internal/debug\", dbg)\nr.GET(\"/files/:name\", h)\nos.Open(p)\n",
    "node_modules/x/index.js": "app.get('/should/not/appear', h)\n",
    "web/app.min.js": "app.get('/minified/skip', h)\n",
}


class Analyse(unittest.TestCase):
    def setUp(self):
        self.src = tempfile.mkdtemp(prefix="eva-src-")
        for rel, text in FILES.items():
            p = os.path.join(self.src, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write(text)

    def tearDown(self):
        shutil.rmtree(self.src, ignore_errors=True)

    def test_routes_across_frameworks(self):
        r = SR.analyse(self.src)["routes"]
        for path, meth in (("/api/orders/{id}", "GET"), ("/api/orders", "POST"), ("/admin/export", "ANY"),
                           ("/invoices/{pk}/", "ANY"), ("/projects/{id}", "PUT"), ("/me", "GET"),
                           ("/api/v1/users/{userId}", "GET"), ("/internal/debug", "ANY"), ("/files/{name}", "GET")):
            self.assertIn(path, r, sorted(r))
            self.assertIn(meth, r[path])
        self.assertNotIn("/should/not/appear", r)
        self.assertNotIn("/minified/skip", r)

    def test_hints_and_section(self):
        res = SR.analyse(self.src)
        h = {k: [f for f, _ in v] for k, v in res["hints"].items()}
        self.assertIn("server/app.js", h["sqli"])
        self.assertIn("app/views.py", h["command_injection"])
        self.assertIn("app/views.py", h["ssti"])
        self.assertIn("server/app.js", h["open_redirect"])
        self.assertIn(os.path.join("src", "main", "java", "Ctl.java"), h["access_control"])
        text = SR.section(res)
        self.assertIn("Code alone is never a report", text)
        self.assertIn("GET /api/orders/{id}", text)
        self.assertIn("Files to read first", text)

    def test_plan_with_source(self):
        pdir = tempfile.mkdtemp(prefix="eva-agents-")
        try:
            p = agentrun.plan(pdir, scope(), gateway_url="http://eva-api:8080", gateway_proxy="eva-proxy:8081",
                              tools_network="eva_tools", providers=PROVIDERS, sessions=["attacker", "victim"],
                              extra_args=["--source", self.src])
            ti = [p.argv[i + 1] for i, a in enumerate(p.argv) if a == "--target"]
            self.assertIn(os.path.abspath(self.src), ti)
            self.assertNotIn("--source", p.argv)
            brief = open(p.instruction_file).read()
            self.assertIn("Source code you have for this program", brief)
            self.assertTrue(os.path.isfile(os.path.join(pdir, "source", "analysis.json")))
            with self.assertRaises(agentrun.EvaRefused):
                agentrun.plan(pdir, scope(), gateway_url="http://eva-api:8080", gateway_proxy="eva-proxy:8081",
                              tools_network="eva_tools", providers=PROVIDERS, extra_args=["--source", "/no/such/dir"])
        finally:
            shutil.rmtree(pdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
