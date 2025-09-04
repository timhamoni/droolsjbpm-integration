/*
 * Copyright 2016 Red Hat, Inc. and/or its affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.kie.server.client.credentials;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.kie.server.client.CredentialsProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.wildfly.security.auth.server.IdentityCredentials;
import org.wildfly.security.auth.server.SecurityDomain;
import org.wildfly.security.auth.server.SecurityIdentity;
import org.wildfly.security.credential.BearerTokenCredential;
import org.wildfly.security.credential.PasswordCredential;
import org.wildfly.security.password.interfaces.ClearPassword;

import static javax.ws.rs.core.HttpHeaders.AUTHORIZATION;

public class SubjectCredentialsProvider implements CredentialsProvider {
    private static final Logger LOGGER = LoggerFactory.getLogger(SubjectCredentialsProvider.class);

    @Override
    public String getHeaderName() {
        return AUTHORIZATION;
    }

    @Override
    public String getAuthorization() {
        SecurityDomain securityDomain = SecurityDomain.getCurrent();
        return createHeaderValue(securityDomain.getCurrentSecurityIdentity());
    }

    /**
     * Create an authentication token from a provided security identity.
     * @param securityIdentity The SecurityDomain to review
     * @return The Authorization header value, or null if it was not possible to create.
     */
    private String createHeaderValue(SecurityIdentity securityIdentity) {
        if (securityIdentity == null) {
            LOGGER.warn("No security identity provided");
            return null;
        }

        IdentityCredentials credentials = securityIdentity.getPrivateCredentials();
        if (credentials == null) {
            return null;
        } else if (credentials.contains(PasswordCredential.class)) {
            ClearPassword clearPassword = credentials.getCredential(PasswordCredential.class).getPassword(ClearPassword.class);
            return "Basic " + Base64.getEncoder().encodeToString(
                    (securityIdentity.getPrincipal().getName() + ":" + String.valueOf(clearPassword.getPassword())).getBytes(StandardCharsets.UTF_8)
            );
        } else if (credentials.contains(BearerTokenCredential.class)) {
            return "Bearer " + credentials.getCredential(BearerTokenCredential.class).getToken();
        } else {
            LOGGER.warn("Credential type not known");
            return null;
        }
    }
}
