// JENKINS_HOME/init.groovy.d script of the e2e tests: OpenID realm whose provider is down,
// offline login and passkey login enabled, user alice with an offline password.
import hudson.model.User
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy
import hudson.util.Secret
import jenkins.model.Jenkins
import jenkins.model.JenkinsLocationConfiguration
import org.jenkinsci.plugins.oic.OfflinePasswordProperty
import org.jenkinsci.plugins.oic.OicSecurityRealm
import org.jenkinsci.plugins.oic.OicServerManualConfiguration
import org.jenkinsci.plugins.oic.properties.OfflineLogin
import org.jenkinsci.plugins.oic.properties.PasskeyLogin

def jenkins = Jenkins.get()
JenkinsLocationConfiguration.get().setUrl(System.getenv("E2E_JENKINS_URL"))

def server = new OicServerManualConfiguration(
        "http://localhost:1/", "http://localhost:1/token", "http://localhost:1/authorize")
def realm = new OicSecurityRealm("jenkins", Secret.fromString("secret"), server, false, null, null)
realm.setProperties([new OfflineLogin(), new PasskeyLogin()])
jenkins.setSecurityRealm(realm)
jenkins.setAuthorizationStrategy(new FullControlOnceLoggedInAuthorizationStrategy())

User.getById("alice", true).addProperty(OfflinePasswordProperty.fromPlainPassword("offline-password-123"))
jenkins.save()
