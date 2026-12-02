package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"
	"github.com/doublejumptokyo/nsuite-kmscli/awseoa"
	"github.com/doublejumptokyo/nsuite-kmscli/kmsutil"
)

var commands = []struct {
	name        string
	description string
	examples    []string
}{
	{"list", "Show list of keys",
		[]string{"-tags=false"}},
	{"new", "Create key",
		[]string{}},
	{"show-address", "Show address of key",
		[]string{"[keyID]"}},
	{"add-tags", "add tag to exist key",
		[]string{"[keyID] [name:value] [name:value]..."}},
}

func buildCommands() []*flag.FlagSet {
	var results []*flag.FlagSet

	for _, command := range commands {
		flagSet := flag.NewFlagSet(command.name, flag.ExitOnError)
		flagSet.Usage = func() {
			if _, err := fmt.Fprintf(flagSet.Output(),
				"%s  %s\n",
				command.name,
				command.description,
			); err != nil {
				panic(err)
			}
			indent := strings.Repeat(" ", len(command.name))
			for _, example := range command.examples {
				if _, err := fmt.Fprintf(flagSet.Output(),
					"%s  %s\n",
					indent,
					example,
				); err != nil {
					panic(err)
				}
			}
		}
		results = append(results, flagSet)
	}
	return results
}

func usage(name string, commandList []*flag.FlagSet) {
	var buffer bytes.Buffer

	if _, err := fmt.Fprintf(&buffer, "Usage of %s:\n", name); err != nil {
		panic(err)
	}

	var maxLen int
	for _, command := range commandList {
		nameLen := len(command.Name())
		if maxLen < nameLen {
			maxLen = nameLen
		}
	}

	for _, command := range commandList {
		var tmp bytes.Buffer
		command.SetOutput(&tmp)
		command.Usage()
		command.SetOutput(os.Stdout)
		indent := strings.Repeat(" ", maxLen-len(command.Name()))
		for _, line := range strings.Split(tmp.String(), "\n") {
			if _, err := fmt.Fprintf(&buffer,
				"%s%s\n",
				indent,
				line,
			); err != nil {
				panic(err)
			}
		}
	}

	fmt.Println(buffer.String())
}

func List(ctx context.Context, svc *kms.Client, flagTags bool, out, errOut io.Writer) (err error) {

	var aliases []kmstypes.AliasListEntry
	in := &kms.ListAliasesInput{}
	for {
		out, err := svc.ListAliases(ctx, in)
		if err != nil {
			return err
		}
		aliases = append(aliases, out.Aliases...)
		if out.NextMarker == nil {
			break
		}
		in.Marker = out.NextMarker
	}

	unreadable := 0
	for _, a := range aliases {
		alias := "None"
		if a.AliasName != nil {
			alias = *a.AliasName
		}
		alias = strings.TrimPrefix(alias, "alias/")
		if strings.HasPrefix(alias, "aws/") {
			continue
		}
		keyID := "None"
		if a.TargetKeyId != nil {
			keyID = *a.TargetKeyId
		}

		tags := ""
		// 鍵に紐づかないエイリアスはタグを持たないので問い合わせない
		if flagTags && a.TargetKeyId != nil {
			tags, err = keyTags(ctx, svc, *a.TargetKeyId)
			if err != nil {
				// タグは補足情報なので、1件読めなくても一覧は最後まで出す
				tags = "(tags unavailable: " + apiErrorCode(err) + ")"
				unreadable++
			}
		}

		if _, err := fmt.Fprintln(out, alias, keyID, tags); err != nil {
			return err
		}
	}

	if unreadable > 0 {
		if _, err := fmt.Fprintf(errOut, "warning: could not read tags for %d key(s)\n", unreadable); err != nil {
			return err
		}
	}
	return nil
}

// keyTags は鍵のタグを "name:value\t" の連結で返す
func keyTags(ctx context.Context, svc *kms.Client, keyID string) (string, error) {
	in := &kms.ListResourceTagsInput{KeyId: aws.String(keyID)}
	out, err := svc.ListResourceTags(ctx, in)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	for _, t := range out.Tags {
		b.WriteString(aws.ToString(t.TagKey) + ":" + aws.ToString(t.TagValue) + "\t")
	}
	return b.String(), nil
}

// apiErrorCode は AWS API エラーならエラーコード（例: AccessDeniedException）を、それ以外はメッセージを返す
func apiErrorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return err.Error()
}

// AddTags は複数のタグを1回の TagResource でまとめて付与する（一部だけ付く状態を作らない）
func AddTags(ctx context.Context, svc *kms.Client, keyID string, tags []kmstypes.Tag) (err error) {
	in := &kms.TagResourceInput{
		KeyId: aws.String(keyID),
		Tags:  tags,
	}
	_, err = svc.TagResource(ctx, in)
	return
}

// parseTags は add-tags の引数 "name:value" を解釈する。
// 最初のコロンで分割するため、値にはコロンを含められる。
func parseTags(args []string) ([]kmstypes.Tag, error) {
	tags := make([]kmstypes.Tag, 0, len(args))
	for _, arg := range args {
		name, value, found := strings.Cut(arg, ":")
		if !found || name == "" {
			return nil, fmt.Errorf("invalid tag %q: must be name:value", arg)
		}
		tags = append(tags, kmstypes.Tag{
			TagKey:   aws.String(name),
			TagValue: aws.String(value),
		})
	}
	return tags, nil
}

func New(ctx context.Context, svc *kms.Client) (err error) {
	signer, err := awseoa.CreateSigner(ctx, svc, big.NewInt(4))
	if err != nil {
		return
	}
	fmt.Println(signer.Address(ctx).String(), signer.ID)
	return
}

func ShowAddress(ctx context.Context, svc *kms.Client, id string) (err error) {
	signer, err := awseoa.NewSigner(ctx, svc, id, big.NewInt(4))
	if err != nil {
		return
	}
	fmt.Println(signer.Address(ctx).String())
	return
}

func main() {
	var err error
	ctx := context.Background()
	commandList := buildCommands()

	myName := ""
	if len(os.Args) > 0 {
		myName = os.Args[0]
	}
	if len(os.Args) < 2 {
		usage(myName, commandList)
		return
	}
	commandName := os.Args[1]
	var command *flag.FlagSet
	for _, cmd := range commandList {
		if cmd.Name() == commandName {
			command = cmd
			break
		}
	}
	if command == nil {
		usage(myName, commandList)
		os.Exit(1)
	}

	svc, err := kmsutil.NewKMSClient(ctx)
	if err != nil {
		panic(err)
	}

	switch command.Name() {
	case "list":
		flagTags := true
		command.BoolVar(&flagTags, "tags", flagTags, "Show tags")
		if err := command.Parse(os.Args[2:]); err != nil {
			command.Usage()
			panic(err)
		}
		if command.NArg() > 0 {
			command.Usage()
			os.Exit(1)
		}
		err = List(ctx, svc, flagTags, os.Stdout, os.Stderr)
	case "new":
		if len(os.Args) > 2 {
			command.Usage()
			os.Exit(1)
		}
		err = New(ctx, svc)
	case "add-tags":
		if len(os.Args) < 4 {
			command.Usage()
			os.Exit(1)
		}
		keyID := os.Args[2]

		// APIを呼ぶ前に全引数を検証する
		tags, parseErr := parseTags(os.Args[3:])
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, parseErr)
			command.Usage()
			os.Exit(1)
		}
		err = AddTags(ctx, svc, keyID, tags)
	case "show-address":
		if len(os.Args) != 3 {
			command.Usage()
			os.Exit(1)
		}
		keyID := os.Args[2]
		err = ShowAddress(ctx, svc, keyID)
	default:
		usage(myName, commandList)
	}

	if err != nil {
		panic(err)
	}
}
