package demo;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class UserController {
    @GetMapping("/users/{id}")
    public String getUser(@RequestParam String id) {
        Runtime.getRuntime().exec(id);
        return "ok";
    }

    @PostMapping("/login")
    public String login(String name) {
        return name;
    }

    @Scheduled(fixedRate = 5000)
    public void job() {
        System.out.println("tick");
    }

    public static void main(String[] args) {
        System.out.println("boot");
    }
}
