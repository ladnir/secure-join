param([Parameter(Mandatory=$true)][string]$Directory,[Parameter(Mandatory=$true)][string]$RunId)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;

public static class LogstarEventObserver {
    public static void Run(string directory, string id) {
        if (!Stopwatch.IsHighResolution || !Regex.IsMatch(id,"^[0-9a-f]{32}$"))
            throw new ArgumentException("High resolution Stopwatch and valid run ID required");
        using (var process=Process.GetCurrentProcess())
        using (var arrivals=new BlockingCollection<string>())
        using (var watcher=new FileSystemWatcher(directory))
        using (var output=new StreamWriter(Path.Combine(directory,"observations.tsv"),false)) {
            var started=new Dictionary<string,long>();
            var waiting=new HashSet<string>();
            var regular=new Regex("^"+id+@"\.p[01]\.s[0-9]{1,2}\.[a-z_]+$");
            int notificationErrors=0, idleScans=0, pendingScans=0, recovered=0, notices=0;
            watcher.NotifyFilter=NotifyFilters.FileName;
            watcher.Created += (s,e) => {
                if (e.Name=="stop" || e.Name.EndsWith(".req") || e.Name.EndsWith(".done")) arrivals.Add(e.Name);
            };
            watcher.Error += (s,e) => { Interlocked.Increment(ref notificationErrors); arrivals.Add("rescan"); };
            watcher.EnableRaisingEvents=true;
            var start=Stopwatch.GetTimestamp();
            var startCpu=process.TotalProcessorTime;
            output.WriteLine("frequency\t"+Stopwatch.Frequency);
            output.WriteLine("start_qpc\t"+start);
            output.Flush();
            bool stop=false;
            Action<string,bool> handle = (name,fallback) => {
                if (name=="stop") { stop=true; return; }
                bool req=name.EndsWith(".req"), done=name.EndsWith(".done");
                if (!req && !done) return;
                var key=Path.GetFileNameWithoutExtension(name);
                if (!regular.IsMatch(key)) throw new IOException("Invalid phase marker identity");
                if (req) {
                    if (started.ContainsKey(key)) return;
                    // Publish only after this QPC observation. The guest cannot sample before it acquires .ack.
                    started.Add(key,Stopwatch.GetTimestamp()); waiting.Add(key);
                    using (File.Open(Path.Combine(directory,key+".ack"),FileMode.CreateNew,
                                     FileAccess.Write,FileShare.ReadWrite)) {}
                } else {
                    long upper=Stopwatch.GetTimestamp();
                    if (!waiting.Remove(key)) {
                        if (started.ContainsKey(key)) return;
                        throw new IOException("Completion without an acknowledged request");
                    }
                    output.WriteLine("boundary\t"+key+"\t"+started[key]+"\t"+upper);
                    output.Flush();
                }
                if (fallback) ++recovered; else ++notices;
            };
            File.WriteAllText(Path.Combine(directory,"ready"),id);
            while (!stop || waiting.Count>0) {
                string name;
                // No repeated directory scans while the computation is working:
                // process each kernel event directly. Safety scans recover a
                // missed notification; with an acknowledged request, check just its .done.
                bool pending=waiting.Count!=0;
                if (arrivals.TryTake(out name,pending?4:750) && name!="rescan") {
                    handle(name,false);
                    continue;
                }
                if (pending && name!="rescan") {
                    ++pendingScans;
                    foreach (string k in new List<string>(waiting))
                        if (File.Exists(Path.Combine(directory,k+".done"))) handle(k+".done",true);
                } else {
                    ++idleScans;
                    foreach (string path in Directory.EnumerateFiles(directory,"*.req"))
                        handle(Path.GetFileName(path),true);
                    foreach (string path in Directory.EnumerateFiles(directory,"*.done"))
                        handle(Path.GetFileName(path),true);
                }
                if (File.Exists(Path.Combine(directory,"stop"))) stop=true;
            }
            output.WriteLine("end_qpc\t"+Stopwatch.GetTimestamp());
            output.WriteLine("observer_cpu_ticks_100ns\t"+(process.TotalProcessorTime-startCpu).Ticks);
            output.WriteLine("notification_errors\t"+notificationErrors);
            output.WriteLine("idle_safety_scans\t"+idleScans);
            output.WriteLine("pending_targeted_checks\t"+pendingScans);
            output.WriteLine("notifications_consumed\t"+notices);
            output.WriteLine("markers_recovered_by_fallback\t"+recovered);
            watcher.EnableRaisingEvents=false;
        }
    }
}
'@
[LogstarEventObserver]::Run($Directory,$RunId)
