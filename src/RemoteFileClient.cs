using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace LinkScope {
    public sealed class RemoteFileInput { public string action {get;set;} public string path {get;set;} public string name {get;set;} public string data {get;set;} public string target {get;set;} }
    internal static class RemoteFileClient {
        static readonly SemaphoreSlim Slot=new SemaphoreSlim(1);
        const int MaxFileBytes=16*1024*1024, MaxEncoded=((MaxFileBytes+2)/3)*4, MaxFrame=24*1024*1024;
        [StructLayout(LayoutKind.Sequential)] struct Status {internal uint Type,State,Accepted,Win32,Specific,Checkpoint,WaitHint,Pid,Flags;}
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out Status info,int size,out int needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
        static uint ServicePid(){
            IntPtr scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new IOException();
            try{IntPtr service=OpenService(scm,"LinkScopeRemote",4);if(service==IntPtr.Zero)throw new IOException();
                try{Status info;int needed;if(!QueryServiceStatusEx(service,0,out info,Marshal.SizeOf(typeof(Status)),out needed)||info.State!=4||info.Pid==0)throw new IOException();return info.Pid;}
                finally{CloseServiceHandle(service);}
            }finally{CloseServiceHandle(scm);}
        }
        static void ReadExact(Stream stream,byte[] buffer){int pos=0;while(pos<buffer.Length){int n=stream.Read(buffer,pos,buffer.Length-pos);if(n<=0)throw new EndOfStreamException();pos+=n;}}
        internal static bool Valid(RemoteFileInput input){
            if(input==null||input.path==null||input.path.Length>700||input.path.IndexOf('\0')>=0)return false;
            switch(input.action){
                case "drives":return input.path==""&&input.name==null&&input.data==null&&input.target==null;
                case "list":case "download":case "delete":return input.name==null&&input.data==null&&input.target==null;
                case "mkdir":case "rename":return !string.IsNullOrEmpty(input.name)&&input.name.Length<=255&&input.data==null&&input.target==null;
                case "upload":return !string.IsNullOrEmpty(input.name)&&input.name.Length<=255&&input.data!=null&&input.data.Length<=MaxEncoded&&input.target==null;
                case "replace":case "edit":return input.name==null&&input.data!=null&&input.data.Length<=MaxEncoded&&input.target!=null&&input.target.Length==64;
                case "move":return input.name==null&&input.data==null&&!string.IsNullOrEmpty(input.target)&&input.target.Length<=700;
                default:return false;
            }
        }
        internal static Dictionary<string,object> Request(RemoteFileInput input){
            if(!Valid(input))throw new HttpError(400,"Invalid file exchange request.");
            if(!Slot.Wait(0))throw new HttpError(429,"File exchange is busy. Retry shortly.");
            try{
                uint expected=ServicePid();
                using(var pipe=new NamedPipeClientStream(".","LinkScope.Remote.Files.v1",PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification,HandleInheritability.None)){
                    pipe.Connect(1500);
                    uint peer;if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out peer)||peer!=expected||peer!=ServicePid())throw new IOException();
                    using(var deadline=new Timer(delegate{try{pipe.Dispose();}catch{}},null,25000,Timeout.Infinite)){
                        byte[] body=Encoding.UTF8.GetBytes(Config.Json().Serialize(input));if(body.Length>MaxFrame)throw new IOException();
                        byte[] len=BitConverter.GetBytes(body.Length);pipe.Write(len,0,4);pipe.Write(body,0,body.Length);pipe.Flush();
                        ReadExact(pipe,len);int n=BitConverter.ToInt32(len,0);if(n<1||n>MaxFrame)throw new IOException();
                        byte[] response=new byte[n];ReadExact(pipe,response);
                        var serializer=Config.Json();serializer.MaxJsonLength=MaxFrame;
                        var result=serializer.Deserialize<Dictionary<string,object>>(new UTF8Encoding(false,true).GetString(response));
                        object ok,error;if(result==null||!result.TryGetValue("ok",out ok)||!(ok is bool))throw new IOException();
                        if(!(bool)ok)throw new HttpError(409,result.TryGetValue("error",out error)&&error is string?(string)error:"File exchange refused the request.");
                        return result;
                    }
                }
            }catch(HttpError){throw;}catch(Exception){throw new HttpError(503,"Remote Management file exchange is unavailable. Check the service and its permissions.");}
            finally{Slot.Release();}
        }
    }
}
