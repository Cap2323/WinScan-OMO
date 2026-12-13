package main
import("fmt";"os")
func main(){if len(os.Args)!=2{return};s,e:=os.Stat(os.Args[1]);if e!=nil{fmt.Println(e);return};fmt.Println(s.Name(),s.Size())}
