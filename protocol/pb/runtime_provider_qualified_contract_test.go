package pb_test

import (
	"testing"

	pb "github.com/GoCodeAlone/workflow-plugin-compute-core/protocol/pb"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// These test-first cases use descriptor reflection so the unmodified released
// contract builds. The old method/wire oracle must pass; the new method is
// deliberately absent on the old release. No transport authorization or
// native hardware is established by a generated descriptor.
// Field shape is explicit: singular implicit-presence scalar, proto3
// optional scalar, real event oneof, repeated list, or legacy string map.
func requireQualifiedDescriptorField(t *testing.T, md protoreflect.MessageDescriptor, name protoreflect.Name, number protoreflect.FieldNumber, kind protoreflect.Kind, shape string) protoreflect.FieldDescriptor {
	t.Helper()
	f := md.Fields().ByName(name)
	if f == nil || f.Number() != number || f.Kind() != kind {
		t.Fatalf("field changed: %s.%s", md.Name(), name)
	}
	oneof := f.ContainingOneof()
	singular := f.Cardinality() == protoreflect.Optional && !f.IsList() && !f.IsMap()
	switch shape {
	case "scalar":
		if !singular || f.HasPresence() || f.HasOptionalKeyword() || oneof != nil {
			t.Fatalf("singular scalar shape changed: %s.%s", md.Name(), name)
		}
	case "optional":
		if !singular || !f.HasPresence() || !f.HasOptionalKeyword() || oneof == nil || !oneof.IsSynthetic() {
			t.Fatalf("explicit optional scalar shape changed: %s.%s", md.Name(), name)
		}
	case "event":
		if !singular || !f.HasPresence() || f.HasOptionalKeyword() || oneof == nil || oneof.IsSynthetic() || oneof.Name() != "event" {
			t.Fatalf("real event oneof shape changed: %s.%s", md.Name(), name)
		}
	case "list":
		if f.Cardinality() != protoreflect.Repeated || !f.IsList() || f.IsMap() || f.HasPresence() || f.HasOptionalKeyword() || oneof != nil {
			t.Fatalf("repeated list shape changed: %s.%s", md.Name(), name)
		}
	case "map":
		if f.Cardinality() != protoreflect.Repeated || f.IsList() || !f.IsMap() || f.HasPresence() || f.HasOptionalKeyword() || oneof != nil ||
			f.MapKey().Kind() != protoreflect.StringKind || f.MapValue().Kind() != protoreflect.StringKind {
			t.Fatalf("string map shape changed: %s.%s", md.Name(), name)
		}
	default:
		t.Fatalf("unknown descriptor test shape: %s", shape)
	}
	return f
}

func TestQualifiedNativeRunDescriptor(t *testing.T) {
	file := pb.File_workflow_plugin_compute_core_protocol_v1_runtime_provider_proto
	service := file.Services().ByName("RuntimeProviderService")
	if service == nil {
		t.Fatal("registered runtime provider service missing")
	}

	t.Run("legacy_wire_unchanged", func(t *testing.T) {
		type field struct {
			name   protoreflect.Name
			number protoreflect.FieldNumber
			kind   protoreflect.Kind
		}
		for _, tc := range []struct {
			message protoreflect.Name
			fields  []field
		}{
			{"ProviderCapabilities", []field{{"provider_id", 1, protoreflect.StringKind}, {"workload_kinds", 2, protoreflect.StringKind}, {"executor_providers", 3, protoreflect.StringKind}, {"runtime_profiles", 4, protoreflect.StringKind}}},
			{"RunRequest", []field{{"executor_provider", 1, protoreflect.StringKind}, {"input", 2, protoreflect.BytesKind}, {"env", 3, protoreflect.MessageKind}, {"task_id", 4, protoreflect.StringKind}, {"lease_id", 5, protoreflect.StringKind}}},
			{"RunEvent", []field{{"stdout", 1, protoreflect.BytesKind}, {"stderr", 2, protoreflect.BytesKind}, {"terminal", 3, protoreflect.MessageKind}}},
			{"RunResult", []field{{"exit_code", 1, protoreflect.Int32Kind}, {"artifact_hash", 2, protoreflect.StringKind}, {"artifacts", 3, protoreflect.StringKind}}},
			{"StartSessionRequest", []field{{"executor_provider", 1, protoreflect.StringKind}, {"input", 2, protoreflect.BytesKind}, {"env", 3, protoreflect.MessageKind}, {"task_id", 4, protoreflect.StringKind}, {"lease_id", 5, protoreflect.StringKind}}},
			{"SessionHandle", []field{{"session_id", 1, protoreflect.StringKind}}},
			{"SessionEvent", []field{{"event_type", 1, protoreflect.StringKind}, {"evidence", 2, protoreflect.BytesKind}, {"ts_unix_nanos", 3, protoreflect.Int64Kind}}},
			{"ControlSessionRequest", []field{{"session_id", 1, protoreflect.StringKind}, {"action", 2, protoreflect.StringKind}, {"payload", 3, protoreflect.BytesKind}}},
			{"ControlSessionResponse", []field{{"healthy", 1, protoreflect.BoolKind}, {"message", 2, protoreflect.StringKind}}},
		} {
			m := file.Messages().ByName(tc.message)
			if m == nil || m.Fields().Len() != len(tc.fields) {
				t.Fatalf("legacy message changed: %s", tc.message)
			}
			for _, want := range tc.fields {
				shape := "scalar"
				switch {
				case tc.message == "RunEvent":
					shape = "event"
				case (tc.message == "RunRequest" || tc.message == "StartSessionRequest") && want.name == "env":
					shape = "map"
				case tc.message == "ProviderCapabilities" && want.name != "provider_id",
					tc.message == "RunResult" && want.name == "artifacts":
					shape = "list"
				}
				requireQualifiedDescriptorField(t, m, want.name, want.number, want.kind, shape)
			}
		}
		describe := file.Messages().ByName("DescribeRequest")
		if describe == nil || describe.Fields().Len() != 0 || describe.Oneofs().Len() != 0 {
			t.Fatal("legacy DescribeRequest must remain empty")
		}
		oldEvents := file.Messages().ByName("RunEvent").Fields()
		if oldEvents.ByName("stdout").ContainingOneof() == nil || oldEvents.ByName("stdout").ContainingOneof() != oldEvents.ByName("stderr").ContainingOneof() || oldEvents.ByName("stdout").ContainingOneof() != oldEvents.ByName("terminal").ContainingOneof() {
			t.Fatal("legacy RunEvent oneof changed")
		}
		for _, tc := range []struct {
			method, input, output protoreflect.Name
			serverStreaming       bool
		}{
			{"Describe", "DescribeRequest", "ProviderCapabilities", false},
			{"Run", "RunRequest", "RunEvent", true},
			{"StartSession", "StartSessionRequest", "SessionHandle", false},
			{"SessionEvents", "SessionHandle", "SessionEvent", true},
			{"ControlSession", "ControlSessionRequest", "ControlSessionResponse", false},
		} {
			m := service.Methods().ByName(tc.method)
			if m == nil || m.Input().Name() != tc.input || m.Output().Name() != tc.output || m.IsStreamingClient() || m.IsStreamingServer() != tc.serverStreaming {
				t.Fatalf("legacy RPC changed: %s", tc.method)
			}
		}
	})

	t.Run("explicit_qualified_rpc", func(t *testing.T) {
		m := service.Methods().ByName("RunQualified")
		if m == nil {
			t.Fatal("explicit qualified RPC is absent; legacy Run must not accept a new authority envelope")
		}
		if m.Input().Name() != "QualifiedRunRequest" || m.Output().Name() != "QualifiedRunEvent" || m.IsStreamingClient() || !m.IsStreamingServer() {
			t.Fatal("qualified RPC has incorrect request/stream contract")
		}
		req := m.Input()
		if req.Fields().Len() != 4 || req.Oneofs().Len() != 0 {
			t.Fatal("qualified request must not carry legacy env, free input or alternate authority fields")
		}
		requireQualifiedDescriptorField(t, req, "profile", 1, protoreflect.StringKind, "scalar")
		requireQualifiedDescriptorField(t, req, "canonical_task", 2, protoreflect.BytesKind, "scalar")
		requireQualifiedDescriptorField(t, req, "canonical_lease", 3, protoreflect.BytesKind, "scalar")
		requireQualifiedDescriptorField(t, req, "canonical_effective_limits", 4, protoreflect.BytesKind, "scalar")
		ev := m.Output()
		out := requireQualifiedDescriptorField(t, ev, "stdout", 1, protoreflect.BytesKind, "event")
		errOut := requireQualifiedDescriptorField(t, ev, "stderr", 2, protoreflect.BytesKind, "event")
		terminal := requireQualifiedDescriptorField(t, ev, "terminal", 3, protoreflect.MessageKind, "event")
		if ev.Fields().Len() != 3 || ev.Oneofs().Len() != 1 || out.ContainingOneof() == nil || out.ContainingOneof() != errOut.ContainingOneof() || out.ContainingOneof() != terminal.ContainingOneof() {
			t.Fatal("qualified events must have exactly one stream member")
		}
		result := terminal.Message()
		if result.Name() != "QualifiedRunResult" || result.Fields().Len() != 3 || result.Oneofs().Len() != 1 {
			t.Fatal("qualified terminal shape changed")
		}
		requireQualifiedDescriptorField(t, result, "binding_sha256", 1, protoreflect.StringKind, "scalar")
		exit := requireQualifiedDescriptorField(t, result, "exit_code", 2, protoreflect.Int32Kind, "optional")
		if !exit.HasPresence() || !exit.HasOptionalKeyword() {
			t.Fatal("qualified success cannot infer an omitted exit code")
		}
		artifacts := requireQualifiedDescriptorField(t, result, "artifacts", 3, protoreflect.MessageKind, "list")
		if !artifacts.IsList() || artifacts.Message().Name() != "QualifiedRunArtifact" || artifacts.Message().Fields().Len() != 3 || artifacts.Message().Oneofs().Len() != 1 {
			t.Fatal("qualified artifacts must be bounded named custody evidence, not paths, raw bytes or provider aggregate proof")
		}
		requireQualifiedDescriptorField(t, artifacts.Message(), "name", 1, protoreflect.StringKind, "scalar")
		requireQualifiedDescriptorField(t, artifacts.Message(), "sha256", 2, protoreflect.StringKind, "scalar")
		size := requireQualifiedDescriptorField(t, artifacts.Message(), "size_bytes", 3, protoreflect.Int64Kind, "optional")
		if !size.HasPresence() || !size.HasOptionalKeyword() {
			t.Fatal("artifact size must be explicitly observed, including zero")
		}
	})
}
