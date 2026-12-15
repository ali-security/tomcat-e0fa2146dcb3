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
package org.apache.catalina.authenticator;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL returned by savedRequestURL() is used as the redirect location once
 * FORM authentication completes. It must never be a protocol relative URL as
 * that would redirect the user to a different host. Browsers treat \ as / so
 * leading backslashes must be handled as well as leading slashes.
 */
@RunWith(Parameterized.class)
public class TestFormAuthenticatorSavedRequestURL {

    @Parameterized.Parameters(name = "{index}: requestURI[{0}], queryString[{1}], expected[{2}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        parameterSets.add(new Object[] { "/foo", null, "/foo" });
        parameterSets.add(new Object[] { "/foo", "a=b", "/foo?a=b" });
        parameterSets.add(new Object[] { "//evil.com/foo", null, "/evil.com/foo" });
        parameterSets.add(new Object[] { "///evil.com/foo", "a=b", "/evil.com/foo?a=b" });
        parameterSets.add(new Object[] { "/\\evil.com/foo", null, "/evil.com/foo" });
        parameterSets.add(new Object[] { "\\/evil.com/foo", null, "/evil.com/foo" });
        parameterSets.add(new Object[] { "\\\\evil.com/foo", "a=b", "/evil.com/foo?a=b" });
        parameterSets.add(new Object[] { "//\\//\\evil.com/", null, "/evil.com/" });

        return parameterSets;
    }

    @Parameter(0)
    public String requestURI;

    @Parameter(1)
    public String queryString;

    @Parameter(2)
    public String expected;

    @Test
    public void testSavedRequestURLNotProtocolRelative() {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        FormAuthenticator authenticator = new FormAuthenticator();
        Assert.assertEquals(expected, authenticator.savedRequestURL(session));
    }
}
