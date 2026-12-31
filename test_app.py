import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from tempfile import TemporaryDirectory
from app import app, ROOT

def sample(name):
    return (ROOT/"samples"/name).read_text()

class Ledger(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env=patch.dict(os.environ, ASM_DATABASE_URL="", ASM_FILE=temp.name+"/test.db")
        env.start()
        self.addCleanup(env.stop)
        self.c=TestClient(app,base_url="http://localhost",headers={"X-Ledger":"1"})
        self.scope=dict(verified=True,approval="TEST",assets=sample("assets.csv"))

    def post(self,path,code=200,**data):
        r=self.c.post("/api/"+path,json=data)
        self.assertEqual(r.status_code,code,r.text)
        return r.json()

    def state(self):
        return self.c.get("/api/state").json()

    def day(self,n):
        return self.post("snapshots",label=str(n),dns=sample(f"day{n}.csv"),xml=sample(f"day{n}.xml"))

    def test_flow(self):
        self.post("scope",**self.scope)
        self.assertEqual(self.day(1)["changes"],0)
        self.assertEqual(self.day(2)["changes"],4)
        self.post("review/1/0")
        self.assertTrue(self.state()["history"][1]["changes"][0]["reviewed"])
        self.post("assign",asset="example.test",owner="SOC",risk="Critical")
        self.assertEqual(self.state()["assets"]["example.test"]["owner"],"SOC")

    def test_permission(self):
        self.scope["verified"]=False
        self.post("scope",422,**self.scope)

    def test_atomic(self):
        self.scope["assets"]+="\nbad,Team,Low"
        self.post("scope",422,**self.scope)
        self.assertFalse(self.state()["assets"])

    def test_outside(self):
        self.post("scope",**self.scope)
        self.post("snapshots",422,label="bad",dns="asset,type,value\nother.example.test,A,192.0.2.10")
        self.post("snapshots",422,label="bad",xml=sample("day1.xml").replace(".10",".99"))
        self.assertFalse(self.state()["history"])

    def test_xml(self):
        for xml in ["<bad","<!DOCTYPE test><nmaprun/>",""]:
            self.post("snapshots",422,label="bad",xml=xml)

    def test_repeat(self):
        self.post("scope",**self.scope)
        self.day(1)
        self.assertEqual(self.post("snapshots",label="same",dns=sample("day1.csv"),xml=sample("day1.xml"))["changes"],0)

    def test_origin(self):
        self.assertEqual(self.c.post("/api/scope",json=self.scope,headers={"sec-fetch-site":"cross-site"}).status_code,403)
        self.assertEqual(self.c.get("/").status_code,200)

