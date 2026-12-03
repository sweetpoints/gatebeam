-- +goose Up
-- SQL grants still control which operations a login may execute. A registered
-- node's application identity is its node ID and epoch, independent of the login.
ALTER TABLE deployment_nodes DROP CONSTRAINT deployment_nodes_principal_key;
ALTER TABLE deployment_nodes ALTER COLUMN principal DROP NOT NULL;
UPDATE deployment_nodes
SET registration = registration - 'Principal' - 'RolePrincipals';

ALTER POLICY deployment_runtime_insert ON deployment_node_runtime WITH CHECK (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);
ALTER POLICY deployment_runtime_update ON deployment_node_runtime USING (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
) WITH CHECK (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);
ALTER POLICY deployment_events_insert ON deployment_node_events WITH CHECK (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);
ALTER POLICY deployment_events_update ON deployment_node_events USING (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
) WITH CHECK (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);
ALTER POLICY query_parts_update ON observability_query_parts USING (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
) WITH CHECK (
 has_table_privilege(session_user,'deployment_nodes'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);

ALTER POLICY http_targets_node_update ON certificates_http_targets USING (
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
) WITH CHECK (
 has_table_privilege(session_user,'certificates_http_challenges'::regclass,'INSERT') OR
 EXISTS(SELECT 1 FROM deployment_nodes n
        WHERE n.id=node_id AND n.epoch=node_epoch AND n.state='active')
);
-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'shared database login migration is forward-only'; END $$;
-- +goose StatementEnd
