/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

/**
 * Unit tests for {@link AbstractEndpoint#checkSni(String, String)}, the SNI
 * host name to protocol (HTTP <code>Host</code> header / HTTP/2
 * <code>:authority</code>) host name matching. These tests run without any TLS
 * handshake so they are independent of the test key stores.
 */
public class TestAbstractEndpointSni {

    private static AbstractEndpoint<?,?> createEndpoint(boolean sslEnabled) {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setSSLEnabled(sslEnabled);
        // A default configuration is always present when SSL is in use
        addSslHostConfig(endpoint, SSLHostConfig.DEFAULT_SSL_HOST_NAME);
        return endpoint;
    }


    private static void addSslHostConfig(AbstractEndpoint<?,?> endpoint, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        sslHostConfig.setHostName(hostName);
        endpoint.addSslHostConfig(sslHostConfig);
    }


    /**
     * CVE-2026-32990. The protocol host name only differs in case from the
     * name of a protected SSLHostConfig. The virtual host mapping is case
     * insensitive so the request is routed to that protected host and the
     * check must therefore select the same - protected - SSLHostConfig rather
     * than falling back to the default one used by the TLS handshake.
     */
    @Test
    public void testHostCaseDifferenceIsRejected() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(true);
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");

        // No SNI, the handshake used the default SSLHostConfig
        Assert.assertFalse(endpoint.checkSni(null, "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni(null, "FooBar"));
        // SNI for a name without a dedicated SSLHostConfig
        Assert.assertFalse(endpoint.checkSni("unknown", "FOOBAR"));

        // SNI for the default SSLHostConfig
        endpoint.setDefaultSSLHostConfigName("localhost");
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni("something", "fooBAR"));

        // The real host name still matches
        Assert.assertTrue(endpoint.checkSni("foobar", "FOOBAR"));
    }


    /**
     * SSLHostConfig host names are case insensitive and are always stored in
     * lower case so they can be matched against the (lower case) SNI value and
     * the protocol host name, whatever its case.
     */
    @Test
    public void testSslHostConfigNameIsCaseInsensitive() {
        AbstractEndpoint<?,?> endpoint = createEndpoint(true);
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "FooBar");

        SSLHostConfig foobar = endpoint.getSSLHostConfig("foobar");
        Assert.assertEquals("foobar", foobar.getHostName());
        Assert.assertNotSame(endpoint.getSSLHostConfig(null), foobar);

        Assert.assertFalse(endpoint.checkSni(null, "foobar"));
        Assert.assertFalse(endpoint.checkSni("localhost", "FOOBAR"));
        Assert.assertTrue(endpoint.checkSni("foobar", "FooBar"));

        endpoint.setDefaultSSLHostConfigName("FooBar");
        Assert.assertEquals("foobar", endpoint.getDefaultSSLHostConfigName());
        Assert.assertSame(foobar, endpoint.getSSLHostConfig(null));
        Assert.assertTrue(endpoint.checkSni(null, "FOOBAR"));
    }


    /**
     * A client sends the SNI host name of a protected virtual host using upper
     * case. Unless the extracted SNI value is converted to lower case the TLS
     * handshake falls back to the default (unprotected) SSLHostConfig while
     * the case insensitive comparison of the SNI host name with the protocol
     * host name accepts a request for the protected virtual host.
     */
    @Test
    public void testUpperCaseSniFromClientHello() throws Exception {
        AbstractEndpoint<?,?> endpoint = createEndpoint(true);
        addSslHostConfig(endpoint, "localhost");
        addSslHostConfig(endpoint, "foobar");

        String sniHostName = extractSni("FOOBAR");
        Assert.assertEquals("foobar", sniHostName);

        // The TLS handshake has to use the SSLHostConfig of the protected host
        Assert.assertSame(endpoint.getSSLHostConfig("foobar"), endpoint.getSSLHostConfig(sniHostName));
        Assert.assertNotSame(endpoint.getSSLHostConfig(null), endpoint.getSSLHostConfig(sniHostName));

        Assert.assertTrue(endpoint.checkSni(sniHostName, "foobar"));
        Assert.assertTrue(endpoint.checkSni(sniHostName, "FOOBAR"));
        Assert.assertFalse(endpoint.checkSni(sniHostName, "localhost"));
    }


    /**
     * The same as {@link #testUpperCaseSniFromClientHello()} for the SNI value
     * provided by OpenSSL to the APR/native connector.
     */
    @Test
    public void testUpperCaseSniFromOpenSSL() {
        final AtomicReference<String> sniHostName = new AtomicReference<>();
        Long defaultSSLContext = Long.valueOf(-32990);
        org.apache.tomcat.jni.SSLContext.registerDefault(defaultSSLContext,
                new org.apache.tomcat.jni.SSLContext.SNICallBack() {
                    @Override
                    public long getSslContext(String hostName) {
                        sniHostName.set(hostName);
                        return 0;
                    }
                });
        try {
            org.apache.tomcat.jni.SSLContext.sniCallBack(defaultSSLContext.longValue(), "FooBar");
            Assert.assertEquals("foobar", sniHostName.get());

            // OpenSSL provides no host name if the client does not use SNI
            org.apache.tomcat.jni.SSLContext.sniCallBack(defaultSSLContext.longValue(), null);
            Assert.assertNull(sniHostName.get());
        } finally {
            org.apache.tomcat.jni.SSLContext.unregisterDefault(defaultSSLContext);
        }
    }


    private static String extractSni(String hostName) throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, null, null);
        SSLEngine sslEngine = sslContext.createSSLEngine(hostName, 443);
        sslEngine.setUseClientMode(true);
        SSLParameters sslParameters = sslEngine.getSSLParameters();
        sslParameters.setServerNames(Collections.<SNIServerName>singletonList(new SNIHostName(hostName)));
        sslEngine.setSSLParameters(sslParameters);

        // Generate the client hello as sent by the client
        ByteBuffer clientHello = ByteBuffer.allocate(sslEngine.getSession().getPacketBufferSize());
        sslEngine.beginHandshake();
        sslEngine.wrap(ByteBuffer.allocate(0), clientHello);
        sslEngine.closeOutbound();

        // Buffer is in write mode as expected by the extractor
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(clientHello);
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        return extractor.getSNIValue();
    }
}
