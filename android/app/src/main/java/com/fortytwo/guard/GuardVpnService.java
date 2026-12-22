package com.fortytwo.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.URL;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

public class GuardVpnService extends VpnService implements Runnable {
    public static final String ACTION_START = "com.fortytwo.guard.START";
    private static final String CHANNEL = "42guard_protection";
    // The DNS server must be assigned to the VPN interface itself.
    private static final String VPN_ADDRESS = "10.42.0.1";
    private static final String LOCAL_DNS = VPN_ADDRESS;
    private static final String UPSTREAM_DNS = "1.1.1.1";
    private static final Set<String> BLOCKED = new HashSet<>(Arrays.asList(
        "malware.test", "phishing.test", "example-malware.invalid", "example-phishing.invalid"
    ));
    private ParcelFileDescriptor vpn;
    private Thread worker;
    private volatile boolean running;

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent != null && ACTION_START.equals(intent.getAction()) && vpn == null) {
            createNotificationChannel();
            startForeground(42, notification());
            try {
                vpn = new Builder().setSession("42GUARD DNS Protection")
                    .addAddress(VPN_ADDRESS, 32).addDnsServer(LOCAL_DNS)
                    .addRoute(LOCAL_DNS, 32).setMtu(1500).establish();
                if (vpn != null) { running = true; new Thread(this::refreshBlocklist, "42guard-feed").start(); worker = new Thread(this, "42guard-dns"); worker.start(); }
            } catch (Exception e) { stopSelf(); }
        }
        return START_STICKY;
    }
    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel c = new NotificationChannel(CHANNEL, "42GUARD protection", NotificationManager.IMPORTANCE_LOW);
            getSystemService(NotificationManager.class).createNotificationChannel(c);
        }
    }
    private Notification notification() {
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        return b.setContentTitle("42GUARD is active").setContentText("Checking DNS domain requests").setSmallIcon(android.R.drawable.stat_sys_warning).build();
    }
    @Override public void run() {
        byte[] packet = new byte[32767];
        try (FileInputStream in = new FileInputStream(vpn.getFileDescriptor());
             FileOutputStream out = new FileOutputStream(vpn.getFileDescriptor())) {
            while (running) {
                int n = in.read(packet);
                if (n < 28 || (packet[0] >> 4 & 15) != 4 || (packet[9] & 255) != 17) continue;
                int ipHeader = (packet[0] & 15) * 4;
                if (n < ipHeader + 8 || u16(packet, ipHeader + 2) != 53) continue;
                int dnsOffset = ipHeader + 8;
                String domain = readQuestion(packet, dnsOffset, n);
                if (domain == null) continue;
                byte[] dnsResponse = domainBlocked(domain) ? blockedResponse(packet, dnsOffset, n) : forwardDns(packet, dnsOffset, n);
                if (dnsResponse == null) continue;
                byte[] response = Arrays.copyOf(packet, dnsOffset + dnsResponse.length);
                // Reverse IPv4 source/destination and UDP source/destination.
                for (int i=0;i<4;i++) { byte t=response[12+i]; response[12+i]=response[16+i]; response[16+i]=t; }
                int src=u16(response,ipHeader), dst=u16(response,ipHeader+2);
                response[ipHeader]=(byte)(dst>>8); response[ipHeader+1]=(byte)dst;
                response[ipHeader+2]=(byte)(src>>8); response[ipHeader+3]=(byte)src;
                response[ipHeader+4]=(byte)((8+dnsResponse.length)>>8); response[ipHeader+5]=(byte)(8+dnsResponse.length);
                response[ipHeader+6]=0; response[ipHeader+7]=0;
                int total=dnsOffset+dnsResponse.length;
                response[2]=(byte)(total>>8); response[3]=(byte)total;
                response[10]=0; response[11]=0;
                int checksum=ipChecksum(response,ipHeader);
                response[10]=(byte)(checksum>>8); response[11]=(byte)checksum;
                System.arraycopy(dnsResponse,0,response,dnsOffset,dnsResponse.length);
                out.write(response,0,total);
            }
        } catch (Exception ignored) { }
    }
    private void refreshBlocklist() {
        try {
            URL url = new URL("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts");
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) url.openConnection();
            c.setConnectTimeout(10000); c.setReadTimeout(15000); c.setUseCaches(false);
            Set<String> fresh = new HashSet<>();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8))) {
                String line; while ((line = reader.readLine()) != null && fresh.size() < 120000) {
                    String trimmed = line.trim(); if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
                    String[] parts = trimmed.split(" +");
                    if (parts.length >= 2 && ("0.0.0.0".equals(parts[0]) || "127.0.0.1".equals(parts[0]))) {
                        String d = parts[1].toLowerCase(Locale.ROOT);
                        if (d.matches("(?=.{1,253}$)[a-z0-9.-]+") && d.contains(".") && !d.equals("localhost")) fresh.add(d);
                    }
                }
            } finally { c.disconnect(); }
            synchronized (BLOCKED) { BLOCKED.addAll(fresh); }
        } catch (Exception ignored) { /* Keep protection running with the last known list. */ }
    }
    private byte[] forwardDns(byte[] p,int off,int n) {
        try {
            int len=n-off;
            byte[] query=Arrays.copyOfRange(p,off,n);
            DatagramSocket s=new DatagramSocket();
            try {
                if (!protect(s)) return null;
                s.setSoTimeout(3500);
                s.send(new DatagramPacket(query,query.length,InetAddress.getByName(UPSTREAM_DNS),53));
                byte[] buf=new byte[4096]; DatagramPacket reply=new DatagramPacket(buf,buf.length);
                s.receive(reply); return Arrays.copyOf(buf,reply.getLength());
            } finally { s.close(); }
        } catch (Exception e) { return null; }
    }
    private byte[] blockedResponse(byte[] p,int off,int n) {
        byte[] r=Arrays.copyOfRange(p,off,n);
        if (r.length < 12) return null;
        r[2]=(byte)0x81; r[3]=(byte)0x83; // response, recursion available, NXDOMAIN
        r[6]=0; r[7]=0; r[8]=0; r[9]=0; r[10]=0; r[11]=0;
        return r;
    }
    private boolean domainBlocked(String d) {
        synchronized (BLOCKED) { for (String item:BLOCKED) if (d.equals(item) || d.endsWith("." + item)) return true; }
        return false;
    }
    private String readQuestion(byte[] p,int off,int n) {
        try {
            int i=off+12; StringBuilder b=new StringBuilder();
            while(i<n) {
                int l=p[i++]&255; if(l==0) break; if((l&0xc0)!=0 || i+l>n) return null;
                if(b.length()>0)b.append('.');
                b.append(new String(p,i,l,StandardCharsets.US_ASCII)); i+=l;
            }
            return b.length()==0?null:b.toString().toLowerCase(Locale.ROOT);
        } catch(Exception e){return null;}
    }
    private int ipChecksum(byte[] p,int len) {
        int sum=0; for(int i=0;i<len;i+=2) sum+=((p[i]&255)<<8)|(p[i+1]&255);
        while((sum>>16)!=0) sum=(sum&65535)+(sum>>16);
        return (~sum)&65535;
    }
    private int u16(byte[] p,int i){return ((p[i]&255)<<8)|(p[i+1]&255);}
    @Override public void onDestroy() {
        running=false; try { if(vpn!=null)vpn.close(); } catch(Exception ignored) {}
        vpn=null; super.onDestroy();
    }
}
