import unittest
from capacity import schedule, sample


class Scheduling(unittest.TestCase):
    def test_stale_overloaded_and_offline(self):
        n=dict(cpu_milli=500,memory_bytes=1000,disk_bytes=500,online=True,updated=80)
        nodes=dict(a=n,b=dict(n,cpu_milli=50),c=dict(n,online=False),
                   d=dict(n,updated=10),e=dict(n,disk_bytes=10),f=dict(n,memory_bytes=1))
        self.assertEqual(schedule(nodes,3,100,200,100,100),['a'])

    def test_cpu_delta(self):
        text='cpu  30 0 0 70 0 0 0 0\ncpu0 30 0 0 70\nMemAvailable: 100 kB\ndisk 2000\n'
        self.assertEqual(sample(text,(0,0))[0]['cpu_milli'],700)
