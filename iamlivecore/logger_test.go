package iamlivecore

import (
	"reflect"
	"testing"
)

func TestResourceARNMappingsWithoutMatch(t *testing.T) {
	provider, empty := "aws", ""
	providerFlag, overrideAwsMapFlag, accountIDFlag = &provider, &empty, &empty
	loadMaps()

	wildcard := []string{"*"}
	tests := []struct {
		name   string
		call   Entry
		action string
		want   interface{} // nil when the action must be omitted
	}{
		{
			name: "action without resource types uses a wildcard",
			call: Entry{Service: "ELBv2", Method: "DescribeTags", Region: "us-east-1", Parameters: map[string][]string{
				"ResourceArns[]": {"arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/example/0123456789abcdef/0123456789abcdef"},
			}},
			action: "elasticloadbalancing:DescribeTags",
			want:   wildcard,
		},
		{
			name:   "action with resource types is still omitted",
			call:   Entry{Service: "EC2", Method: "CreateVpc", Region: "us-east-1"},
			action: "ec2:CreateTags",
			want:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got interface{}
			for _, statement := range getStatementsForProxyCall(tt.call) {
				if statement.Action[0] == tt.action {
					got = statement.Resource
				}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("%s resource = %v, want %v", tt.action, got, tt.want)
			}
		})
	}
}
