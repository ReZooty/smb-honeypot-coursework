import asyncio
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import client
import honeypot
from inspect_smb import Monitor, overflow_risk
from decoy import Decoy, DATA, frame
from archive import frames


class Unit(unittest.TestCase):
    def test_address(self):
        for host,net in [("0.0.0.0",None),("10.0.0.1",None),("10.0.0.1","0.0.0.0/0")]:
            with self.assertRaises(ValueError):
                honeypot.policy(host,net)
        self.assertEqual(honeypot.policy("10.0.0.1","10.0.0.2").num_addresses,1)

    def test_overflow_math(self):
        self.assertFalse(overflow_risk(65536,16,32))
        self.assertFalse(overflow_risk(0xffffffff-16,16,32))
        self.assertTrue(overflow_risk(0xffffffff-15,16,32))
        self.assertFalse(overflow_risk(0xffffffff,33,32))

    def test_frames(self):
        m=Monitor()
        pkt=frame(b"TEST")
        self.assertEqual(frames([(103,pkt[3:]),(100,pkt[:3]),(100,pkt[:3])],100,m),"complete")
        self.assertEqual(m.events["foreign"],1)
        self.assertEqual(frames([(105,b"x")],100,m),"gap")
        self.assertEqual(frames([(100,pkt[:-1])],100,m),"partial")

    def test_legacy_not_cve(self):
        m=Monitor()
        m.inspect(b"\xffSMB"+bytes(28))
        self.assertFalse(m.alerts)

    def test_no_session(self):
        d=Decoy()
        req=bytearray(64)
        req[:4]=b"\xfeSMB"
        req[4]=64
        req[12]=8
        self.assertEqual(d.reply(bytes(req),"read",Monitor())[12:16],b"\x22\0\0\xc0")

    def test_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"events"
            p.write_text("{}\nnot-json\n")
            self.assertEqual(honeypot.report(p)["invalid_rows"],2)


class Service(unittest.IsolatedAsyncioTestCase):
    async def test_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"events"
            async with await asyncio.start_server(lambda r,w: w.close(),"127.0.0.1",0) as s:
                port=s.sockets[0].getsockname()[1]
            task=asyncio.create_task(honeypot.serve("127.0.0.1",port,None,p))
            try:
                await asyncio.sleep(.2)
                with patch.object(client,"SERVER",("127.0.0.1",port)):
                    with client.socket.create_connection(client.SERVER,timeout=4) as sock:
                        with contextlib.redirect_stdout(io.StringIO()):
                            await asyncio.to_thread(client.TestGuest(sock).run)
                await asyncio.sleep(.1)
                row=json.loads(p.read_text())
                self.assertEqual(row["actions"].count("read_budget"),2)
                self.assertEqual(row["actions"].count("write_budget_denied"),1)
                self.assertNotIn("TRAINING",p.read_text())
                self.assertEqual(row["alerts"],{})
                self.assertEqual(row["result"],"done")
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

if __name__=="__main__":
    unittest.main()
