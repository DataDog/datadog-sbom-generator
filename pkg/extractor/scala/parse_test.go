package scala_test

import (
	"testing"

	"github.com/DataDog/datadog-sbom-generator/pkg/extractor/scala"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseScala(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		src       string
		wantError bool
	}{
		{
			name: "Scala 2 brace syntax",
			src: `object Dependencies {
  val catsVersion = "2.12.0"
  val cats = "org.typelevel" %% "cats-core" % catsVersion
}
`,
		},
		{
			name: "Scala 3 / sbt 2 indentation syntax",
			src: `object Dependencies:
  val catsVersion = "2.12.0"
  val cats = "org.typelevel" %% "cats-core" % catsVersion
`,
		},
		{
			name: "sbt build with backticks, comments, and string interpolation",
			src: "// line comment\n" +
				"/* block comment */\n" +
				"val ver = \"1.2.3\"\n" +
				"val `my-lib` = \"com.example\" %% s\"lib-$ver\" % ver\n" +
				"libraryDependencies += `my-lib`\n",
		},
		{
			name: "empty source",
			src:  "",
		},
		{
			name:      "malformed input returns partial tree without panicking",
			src:       "object Broken { val = ",
			wantError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tree, err := scala.ParseScala([]byte(tt.src))
			require.NoError(t, err)
			require.NotNil(t, tree)
			defer tree.Close()

			root := tree.RootNode()
			require.NotNil(t, root)
			assert.Equal(t, "compilation_unit", root.Kind())
			assert.Equal(t, tt.wantError, root.HasError())
		})
	}
}
