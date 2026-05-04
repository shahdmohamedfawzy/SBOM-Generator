package com.example;

// More imports in a separate file
// Parser must scan ALL .java files

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.apache.httpcomponents.httpclient.HttpClient;
import com.squareup.okhttp3.OkHttpClient;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.http.HttpRequest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import redis.clients.jedis.Jedis;
import org.mongodb.morphia.Morphia;
import com.mongodb.client.MongoClient;

public class Service {

    public void callApi(String url) {
        OkHttpClient client = new OkHttpClient();
        System.out.println("Calling: " + url);
    }
}