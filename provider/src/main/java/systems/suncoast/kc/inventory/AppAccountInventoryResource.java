package systems.suncoast.kc.inventory;

import jakarta.ws.rs.DefaultValue;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.managers.AppAuthManager;
import org.keycloak.services.managers.AuthenticationManager;

import java.util.List;
import java.util.Map;
import java.util.Objects;

@Path("")
public final class AppAccountInventoryResource {
    private static final String READER = "keycloak-app-account-inventory";
    private static final int MAX_OFFSET = 50000;

    private final KeycloakSession session;

    public AppAccountInventoryResource(KeycloakSession session) {
        this.session = session;
    }

    @GET
    @Path("clients")
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(
            @QueryParam("first") @DefaultValue("0") int first,
            @QueryParam("max") @DefaultValue("20") int max) {
        RealmModel realm = session.getContext().getRealm();
        if (realm == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        AuthenticationManager.AuthResult authentication = new AppAuthManager.BearerTokenAuthenticator(session)
                .setRealm(realm)
                .setConnection(session.getContext().getConnection())
                .setHeaders(session.getContext().getRequestHeaders())
                .authenticate();
        if (authentication == null) {
            return Response.status(Response.Status.UNAUTHORIZED).header("WWW-Authenticate", "Bearer").build();
        }
        ClientModel client = authentication.getClient();
        if (client == null || !client.isEnabled() || !client.isServiceAccountsEnabled()
                || !READER.equals(client.getClientId())
                || !Objects.equals(client.getId(), authentication.getUser().getServiceAccountClientLink())) {
            return Response.status(Response.Status.FORBIDDEN).build();
        }
        if (first < 0 || first > MAX_OFFSET || max < 1 || max > 25) {
            return Response.status(Response.Status.BAD_REQUEST).entity(Map.of("error", "Invalid page")).build();
        }

        List<ClientSummary> clients = realm.getClientsStream(first, max + 1)
                .map(row -> new ClientSummary(row.getClientId(), row.getName(), row.getProtocol(),
                        row.isEnabled(), row.isPublicClient(), row.isServiceAccountsEnabled()))
                .toList();
        return Response.ok(Map.of(
                "items", clients.subList(0, Math.min(max, clients.size())),
                "has_more", clients.size() > max && first + max <= MAX_OFFSET))
                .header("Cache-Control", "private, no-store").build();
    }

    public record ClientSummary(String client_id, String display_name, String protocol,
                                boolean enabled, boolean public_client, boolean service_account_enabled) {
    }
}
